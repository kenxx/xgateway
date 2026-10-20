//! Owned operation jobs: execute once, retry only durable start and finalization.
use super::{
    ApiResult, Backend, Command, now,
    persistence::{
        AcceptedOperation, ApiError, ControlStore, NewOperation, Operation, OperationStatus,
    },
};
use futures::FutureExt;
use serde_json::{Value, json};
use std::panic::AssertUnwindSafe;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, oneshot},
    task::{AbortHandle, JoinHandle},
};

const ATTEMPTS: usize = 5;
const RETRY_DELAY: Duration = Duration::from_millis(50);

pub struct AcceptedJob {
    pub accepted: AcceptedOperation,
    pub completion: Option<oneshot::Receiver<ApiResult<Value>>>,
}

#[derive(Default)]
pub struct OperationRunner {
    jobs: Mutex<BTreeMap<String, JoinHandle<()>>>,
    executions: Mutex<BTreeMap<String, AbortHandle>>,
    failure: Mutex<Option<String>>,
}
impl OperationRunner {
    /// Keep acceptance and owner assignment in one retained task. Dropping the
    /// HTTP/automatic response waiter cannot strand a newly committed operation.
    pub fn accept_and_submit(
        self: &Arc<Self>,
        backend: Arc<dyn Backend>,
        control: ControlStore,
        request: NewOperation,
        command: impl FnOnce(Operation) -> Command + Send + 'static,
        permit: Option<OwnedSemaphorePermit>,
    ) -> oneshot::Receiver<ApiResult<AcceptedJob>> {
        let id = super::candidates::opaque_id("accept");
        let runner = self.clone();
        let failure_id = id.clone();
        let (sender, receiver) = oneshot::channel();
        let mut jobs = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        jobs.retain(|_, job| !job.is_finished());
        let job = tokio::spawn(async move {
            let result = AssertUnwindSafe(async {
                let accepted = control
                    .accept_operation(request)
                    .await
                    .map_err(super::map_error)?;
                let completion = if accepted.replayed {
                    None
                } else {
                    Some(runner.submit(
                        backend,
                        control,
                        command(accepted.operation.clone()),
                        permit,
                    ))
                };
                Ok(AcceptedJob {
                    accepted,
                    completion,
                })
            })
            .catch_unwind()
            .await
            .unwrap_or_else(|_| Err(runner.recovery_required(&failure_id)));
            let _ = sender.send(result);
        });
        jobs.insert(id, job);
        receiver
    }

    pub fn submit(
        self: &Arc<Self>,
        backend: Arc<dyn Backend>,
        control: ControlStore,
        command: Command,
        permit: Option<OwnedSemaphorePermit>,
    ) -> oneshot::Receiver<ApiResult<Value>> {
        let id = command.operation.id.clone();
        let runner = self.clone();
        let operation_id = id.clone();
        let (sender, receiver) = oneshot::channel();
        let mut jobs = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        jobs.retain(|_, job| !job.is_finished());
        if self
            .failure
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
        {
            let _ = sender.send(Err(ApiError::new(
                "interrupted",
                "operation runner requires restart recovery",
                503,
            )
            .with_details(json!({"recovery_required":true}))));
            return receiver;
        }
        if jobs.contains_key(&id) {
            let _ = sender.send(Err(ApiError::new(
                "operation_in_progress",
                "operation already has an execution owner",
                409,
            )));
            return receiver;
        }
        let job = tokio::spawn(async move {
            let _permit = permit;
            let result = AssertUnwindSafe(runner.run(backend, &control, command))
                .catch_unwind()
                .await
                .unwrap_or_else(|_| Err(runner.recovery_required(&operation_id)));
            let _ = sender.send(result);
        });
        jobs.insert(id, job);
        receiver
    }

    /// The daemon supervisor polls this alongside its other owned services.
    pub fn check(&self) -> anyhow::Result<()> {
        let mut jobs = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        // The lifecycle task itself has no business code and catches the only
        // user-controlled future in a child task. Retain handles until reaped.
        jobs.retain(|_, job| !job.is_finished());
        if let Some(reason) = self
            .failure
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            anyhow::bail!("{reason}");
        }
        Ok(())
    }

    pub async fn drain(&self) -> anyhow::Result<()> {
        loop {
            let empty = {
                let mut jobs = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
                jobs.retain(|_, job| !job.is_finished());
                jobs.is_empty()
            };
            if empty {
                return self.check();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn recovery_required(&self, id: &str) -> ApiError {
        *self.failure.lock().unwrap_or_else(|p| p.into_inner()) = Some(format!(
            "operation {id} could not be durably finalized; restart recovery required"
        ));
        ApiError::new("interrupted", "operation requires restart recovery", 503)
            .with_details(json!({"recovery_required":true,"confirmed_effects":[],"unknown_effects":["durable operation completion"]}))
    }

    async fn run(
        &self,
        backend: Arc<dyn Backend>,
        control: &ControlStore,
        mut command: Command,
    ) -> ApiResult<Value> {
        let id = command.operation.id.clone();
        let mut started = false;
        for attempt in 0..ATTEMPTS {
            match control.start_operation(&id, "preparing", now()).await {
                Ok(operation) => {
                    command.operation = operation;
                    started = true;
                    break;
                }
                Err(error) => {
                    let already_owned = error
                        .downcast_ref::<ApiError>()
                        .is_some_and(|error| error.code == "operation_in_progress");
                    // A failed acknowledgement may follow a committed write.
                    // This runner is the sole owner assigned at acceptance.
                    if let Ok(Some(operation)) = control.operation(&id).await {
                        if operation.status.is_terminal() {
                            return operation_result(operation);
                        }
                        if operation.status == OperationStatus::Running {
                            if already_owned && attempt == 0 {
                                return Err(ApiError::new(
                                    "operation_in_progress",
                                    "operation already has an execution owner",
                                    409,
                                ));
                            }
                            command.operation = operation;
                            started = true;
                            break;
                        }
                    }
                    if attempt + 1 < ATTEMPTS {
                        tokio::time::sleep(RETRY_DELAY).await;
                    }
                }
            }
        }
        let result = if started {
            let execution = tokio::spawn(async move { backend.execute(command).await });
            self.executions
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(id.clone(), execution.abort_handle());
            let outcome = execution.await;
            self.executions
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id);
            outcome.unwrap_or_else(|_| {
                Err(ApiError::new(
                    "interrupted",
                    "operation execution stopped before completion",
                    503,
                )
                .with_details(
                    json!({"confirmed_effects":[],"unknown_effects":["operation execution"]}),
                ))
            })
        } else {
            Err(ApiError::new(
                "dependency_unavailable",
                "operation could not start; no effects applied",
                503,
            )
            .with_details(json!({"confirmed_effects":[],"unknown_effects":[]})))
        };
        // Retain the result across retries. Never repeat the business command.
        for attempt in 0..ATTEMPTS {
            if let Ok(Some(operation)) = control.operation(&id).await
                && operation.status.is_terminal()
            {
                return operation_result(operation);
            }
            if let Ok(operation) = control.finish_operation(&id, result.clone(), now()).await {
                return operation_result(operation);
            }
            if attempt + 1 < ATTEMPTS {
                tokio::time::sleep(RETRY_DELAY).await;
            }
        }
        let _ = control.set_phase(&id, "recovery_required").await;
        Err(self.recovery_required(&id))
    }

    /// Stop execution only after the runtime's mutation barrier is quiescent.
    /// Lifecycle owners keep running so cancelled jobs reach a durable result.
    pub fn cancel_executions(&self) -> usize {
        let executions = self.executions.lock().unwrap_or_else(|p| p.into_inner());
        for task in executions.values() {
            task.abort();
        }
        executions.len()
    }
}

fn operation_result(operation: super::persistence::Operation) -> ApiResult<Value> {
    match operation.error {
        Some(error) => Err(error),
        None => Ok(operation.result.unwrap_or(Value::Null)),
    }
}

#[cfg(test)]
mod tests;
