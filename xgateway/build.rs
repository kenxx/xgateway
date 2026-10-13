fn main() -> Result<(), Box<dyn std::error::Error>> {
    let schema = "proto/v2fly/app/router/routercommon/common.proto";
    let extensions = "proto/v2fly/common/protoext/extensions.proto";
    println!("cargo:rerun-if-changed={schema}");
    println!("cargo:rerun-if-changed={extensions}");
    let mut config = prost_build::Config::new();
    config.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);
    config.compile_protos(&[schema], &["proto/v2fly"])?;
    Ok(())
}
