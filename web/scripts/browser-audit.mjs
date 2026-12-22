// Isolated product regression checks for the production management UI.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { report } from '../tests/fixtures/traffic.ts';

const entry = new URL(process.env.XG_URL ?? 'http://127.0.0.1:5173/');
assert.ok(['127.0.0.1', 'localhost', '[::1]'].includes(entry.hostname) && entry.protocol === 'http:',
  'Use the loopback production preview. This suite must never connect to a real gateway.');
const url = entry.href;
const directory = process.env.XG_SCREEN_DIR;
const { chromium } = await import(process.env.XG_PLAYWRIGHT_MODULE ?? 'playwright');
const browser = await chromium.launch({
  executablePath: process.env.XG_CHROMIUM_PATH,
  args: process.env.XG_CHROMIUM_PATH ? ['--no-sandbox', '--disable-dev-shm-usage'] : [],
});
const now=Date.now(), iso=new Date(now).toISOString();
const meta={instance_id:'fixture',config_generation:7,control_revision:'3',observed_at:iso,updating:false};
const system={meta,version:'0.1.5',kernel:'Linux 6.12',started_at:iso,uptime_ms:28900000,config:{generation:7,source_changed:true},interfaces:{lans:[{lan_id:'office',interface:'ens19',address:'10.0.0.1/24'}],wan:{name:'ens18'}},capabilities:{},termination_guards:{used:2,capacity:65536}};
const health={meta,status:'degraded',components:{host_state:{status:'ok'},nodes:{status:'degraded',target_count:3,unavailable_count:1,affected_targets:[{name:'tokyo-backup',consecutive_failures:3,up:false,error:'连接超时'}]},dns:{status:'ok'},dhcp:{status:'ok'},storage:{status:'ok'}}};
const stats={meta,counter_since:iso,sample_completed_at:iso,proxy:{sessions_open:{tcp:48,udp:16},payload_to_client_total:'7774860800',payload_from_client_total:'36285760'},dns:{queries_total:'300000',cache_hits_total:'248732'}};
const groups=[{name:'global',type:'select',selected:'hk-primary',resolution:{node:'hk-primary'},proxy_sessions_open:52},{name:'fallback',type:'auto',selected:null,resolution:{node:null},proxy_sessions_open:12}];
const sample=report();
sample.status={...sample.status,last_collected_at:Math.floor(now/1000),stale:false,complete:true,attachments_complete:true};
const counters=(n)=>({upload_bytes:String(10000*n),download_bytes:String(120000*n),total_bytes:String(130000*n),proxy_upload_bytes:String(2500*n),proxy_download_bytes:String(20000*n),proxy_total_bytes:String(22500*n)});
sample.totals=counters(9000);sample.lifetime=counters(51000);
sample.series=Array.from({length:24},(_,i)=>({at:Math.floor(now/1000)-3600*(23-i),...counters([16,50,34,58,18,24,37,29,72,68,26,19,45,80,61,46,37,77,61,91,56,84,31,61][i])}));
sample.from=sample.series[0].at;sample.to=sample.series.at(-1).at;
sample.clients=sample.clients.map(row=>({...row,counters:counters(800),lifetime:counters(2300)}));
sample.nodes=sample.nodes.map(row=>({...row,counters:counters(800),lifetime:counters(2300)}));
const leases=Array.from({length:5},(_,i)=>({lan_id:'office',kind:'lease',hostname:['Studio Mac','iPad Pro','iPhone','Desktop','Bedroom TV'][i],mac:'aa:bb:cc:dd:ee:0'+i,ip:'10.0.0.'+(10+i),lease_id:'unique'+i,can_revoke:true,static_binding:false,granted_at:iso,expires_at:new Date(now+3*3600000).toISOString()}));
const makePage=(items=[],extra={})=>({meta,snapshot:{id:'snapshot',started_at:iso,completed_at:iso,expires_at:new Date(now+600000).toISOString(),complete:true,consistency:'database_snapshot',captured_count:items.length,truncation_reason:null},next_cursor:null,items,page:{next_cursor:null,limit:100},total:items.length,...extra});
const routes={
 '/':'网关概览','/groups':'策略组','/nodes':'节点','/flows':'连接与会话','/traffic':'流量统计','/dns':'DNS','/dhcp':'设备与 DHCP 租约','/rules':'规则','/providers':'规则订阅','/config':'配置管理','/host':'宿主状态','/activity':'活动与审计','/operations':'操作中心','/connection':'连接设置'
};
for(const group of groups) Object.assign(group,{config_generation:7,members:['hk-primary','tokyo-backup'],status:'active',selected_source:'default',selection_revision:'1',default:'hk-primary',listen_port:null,drain_deadline:null,flow_observations:{count:17,approximate:true},resolution:{status:'determined',node:'hk-primary',candidates:[]}});
const nodes=['hk-primary','tokyo-backup'].map((name,i)=>({name,config_generation:7,status:'active',definition_id:name,type:'ss2022',server:i?'192.0.2.8':'192.0.2.7',port:443,cipher:'2022-blake3-aes-128-gcm',health:{up:i===0,latency_ms:i?null:53,consecutive_failures:i?3:0,last_checked_at:iso,next_check_at:iso,error:i?'模拟连接超时':null},used_by:['global'],proxy_sessions_open:i?0:4,payload_from_client_total:'45000',payload_to_client_total:'854300',proxy_counters_complete:true}));
const flows=[{id:'fixture-tcp-1',kind:'proxy_session',protocol:'tcp',state:'active',client:{ip:'10.0.0.10',port:58743},destination:{ip:'192.0.2.8',port:443},domain:'example.test',domain_source:'dns',target:{type:'group',name:'global'},node:'hk-primary',node_definition_id:'fixture-node',config_generation:7,created_at:iso,last_activity_at:iso,first_observed_at:null,last_observed_at:null,cache_expires_at:null,can_terminate:true,termination_unavailable_reason:null,stale_generation:false,payload_from_client_total:'5000',payload_to_client_total:'34000',rule:{index:0,text:'DOMAIN,example.test,global'}}];
const reads=[];
const errors=[], defects=[];
const fixed={in_sync:true};
const config={meta,config_generation:7,loaded_at:iso,source_changed:false,dependency_changed:false,persistent_overrides:{global:{member:'hk-primary',revision:'2'}},config:{lans:[],dns:{},routing:{}}};
const host={meta,config_generation:7,in_sync:true,checked_at:iso,sysctl:[{key:'net.ipv4.ip_forward',expected:1,actual:1,in_sync:true}],policy_routing:{...fixed,rule_present:true,route_present:true},nftables:{...fixed,table:'xgateway',present:true},tc:[],bpf_maps:[],lan_interfaces:[],termination_enforcement:{}};
const rule={index:0,text:'DOMAIN,example.test,global',kind:'domain',config_generation:7,target:{type:'group',name:'global'},
 counters:{dataplane_packets_total:'5217',dataplane_l3_bytes_total:'491485',flow_observations_created_total:'42',proxy_sessions_created_total:'17',proxy_sessions_closed_total:'9',dns_decisions_total:'339',proxy_payload_from_client_total:'37942',proxy_payload_to_client_total:'434302',proxy_sessions_open:8}};
const upstream={name:'office-dns',via:'global',servers:[{address:'https://resolver.example.test/dns-query',up:true,last_response_at:iso,latency_ms:42,queries_total:'720',timeouts_total:'2',failures_total:'0',counter_epoch:iso}]};
const dnsCache={domain:'example.test',type:'A',class:'IN',upstream:'office-dns',answers:['192.0.2.8'],recursion_desired:true,checking_disabled:false,dnssec_ok:false,edns_present:true,cached_at:iso,expires_at:iso,ttl_remaining_ms:132000};
const mapping={ip:'192.0.2.8',domain:'example.test',target:{type:'group',name:'global'},config_generation:7,rule,published_at:iso,expires_at:iso,ttl_remaining_ms:132000,conflict:false,previous:null,attribution:'dns'};
const provider={name:'office-rules',type:'http',behavior:'domain',source:{kind:'url',url:'https://config.example.test/rules'},via:'global',loaded_sha256:'fixture-abcdef',loaded_at:iso,last_attempt_at:iso,next_update_at:iso,interval_ms:60000,entries:158,size_bytes:'3732',status:'loaded',last_error:null};
const changes=[{id:'18',time:iso,kind:'config',action:'reload',actor:'fixture',request_id:'fixture-request',operation_id:'remote-fixture',config_generation:7,control_revision:'3',target:{},before:{generation:6},after:{generation:7},outcome:'succeeded',error:null}];
const makeData={'/dns/mappings':makePage([mapping]),'/dns/cache':makePage([dnsCache]),'/dns/upstreams':makePage([upstream]),
 '/rules':makePage([rule]),'/rule-providers':makePage([provider]),'/changes':makePage(changes),'/auth':{role:'admin',actor:'fixture'},'/system':system,'/system/health':health,'/stats':stats,'/groups':makePage(groups),'/nodes':makePage(nodes),'/flows':makePage(flows),'/traffic':sample,'/config':config,'/system/host':host,'/dhcp/leases':makePage(leases,{pools:[]})};
if (directory) await mkdir(directory, { recursive: true });
try {
for (const [device,width,height] of [['desktop',1440,950],['tablet',820,1180],['phone',390,844],['narrow',320,740]]) {
 const page=await browser.newPage({viewport:{width,height},isMobile:width<=390,hasTouch:width<1024,deviceScaleFactor:1});
 let current='login', trafficError=false, configMode='unchanged', nodeMode='normal';
 const writes=[];
 const scripts=[];
 page.on('request', request => {
   if (request.resourceType() === 'script' || new URL(request.url()).pathname.endsWith('.js')) scripts.push(new URL(request.url()).pathname);
 });
 await page.route('**/*', route => {
   const request = route.request();
   const target = new URL(request.url());
   if (target.origin === entry.origin && request.method() === 'GET' && !target.pathname.includes('/api/')) {
     return route.continue();
   }
   errors.push([device, current, 'blocked unexpected request: ' + target.pathname]);
   return route.abort();
 });
 const op=(type,result,error=null)=>({id:'fixture-'+type, type, status:error?'failed':'succeeded',phase:'finished',actor:'fixture',request_id:'fixture-request',created_at:iso,started_at:iso,finished_at:iso,base_generation:7,target_generation:7,result,error});
 page.on('pageerror',e=>{console.error(device,current,e.message);errors.push([device,current,e.message]);});
 page.on('console', m => {
   const expectedFailure = /\/api\/v1\/(traffic|nodes)(\?|$)/.test(m.location().url) && m.text().includes('502 (Bad Gateway)');
   const expectedTargetFailure = new URL(m.location().url || url).searchParams.get('domain') === 'notfound.example' && m.text().includes('503 (Service Unavailable)');
   if (['warning','error'].includes(m.type()) && !expectedFailure && !expectedTargetFailure) errors.push([device,current,m.text()]);
 });
 await page.route('**/api/v1/**',async route=>{
  const req=route.request(), u=new URL(req.url()), name=u.pathname.slice('/api/v1'.length);
  reads.push(name);
  if(req.method()==='POST'&&['/config/validate','/config/reload'].includes(name)){
   writes.push({name,key:req.headers()['idempotency-key'],body:req.postDataJSON()});
   if(name==='/config/validate')return route.fulfill({json:op('validate',{candidate_id:'candidate-'+configMode,base_generation:7,expires_at:new Date(now+600000).toISOString(),restart_required:configMode==='restart',restart_fields:['api.listen'],diagnostics:[],diff:{nodes:{},groups:{},providers:[{name:'fixture-set',content_changed:true}],overrides:{invalidated:['legacy']}}})});
   if(configMode==='restore')return route.fulfill({json:op('reload',null,{code:'config_apply_failed',message:'模拟发布失败',http_status:503,details:{confirmed_effects:['previous routing configuration restored','candidate DHCP configuration was not activated'],unknown_effects:['connections and DNS replies observed while candidate routing was visible']}})});
   return route.fulfill({json:op('reload',{changed:configMode==='published',generation:{from:7,to:configMode==='published'?8:7},overrides:{invalidated:configMode==='published'?['legacy']:[]},draining_groups:[]})});
  }
  if(req.method()==='PUT'&&name==='/groups/global/selection'){
    writes.push({name,body:req.postDataJSON()});
    return route.fulfill({json:op('group',{selected:'tokyo-backup'})});
  }
  if(req.method()==='POST'&&name==='/nodes/tokyo-backup/healthcheck'){
    writes.push({name,body:req.postDataJSON()});
    return route.fulfill({json:op('node-health',{config_generation:7,checks:[{
      node:'tokyo-backup',definition_id:'tokyo-backup',up:false,latency_ms:null,applied:true,reason:null,error:'模拟探测确认不可达',
    }]})});
  }
  if(req.method()!=='GET'){errors.push([device,current,'unexpected write '+name]);return route.abort();}
  if(name==='/events')return route.fulfill({contentType:'text/event-stream',body:'id: fixture:1\nevent: stream.ready\ndata: {}\n\n'});
  if(name==='/traffic'&&u.searchParams.get('domain')==='notfound.example')
   return route.fulfill({status:503,json:{error:{code:'fixture_unavailable',message:'模拟目标查询失败'}}});
  if(name==='/traffic'&&trafficError)return route.fulfill({status:502,json:{error:{code:'fixture_unavailable',message:'模拟读取失败'}}});
  if(name==='/traffic'&&u.searchParams.get('node')){
   const lp=v=>({...v,upload_bytes:'0',download_bytes:'0',total_bytes:'0'});
   return route.fulfill({json:{...sample,totals:lp(sample.totals),lifetime:lp(sample.lifetime),series:sample.series.map(lp),clients:sample.clients.map(row=>({...row,counters:lp(row.counters),lifetime:lp(row.lifetime)})),destinations:{...sample.destinations,available:false,items:[]}}});
  }
  if(name==='/nodes'&&nodeMode!=='normal'){
    if(nodeMode==='failed')return route.fulfill({status:502,json:{error:{code:'fixture_unavailable',message:'模拟读取节点失败'}}});
    if(u.searchParams.get('cursor'))return route.fulfill({json:makePage([nodes[1]])});
    return route.fulfill({json:makePage([nodes[0]],{next_cursor:'fixture-next'})});
  }
  if(name==='/operations/remote-fixture')return route.fulfill({json:{...op('remote',{ok:true}),id:'remote-fixture'}});
  if(!Object.hasOwn(makeData,name)&&name!=='/rules/match'){
    errors.push([device,current,'missing fixture for '+name]);
    return route.fulfill({status:404,json:{error:{code:'fixture_missing',message:'没有匹配的模拟响应'}}});
  }
  if(name==='/rules/match')return route.fulfill({json:{meta,scope:'routing_decision',match_status:'matched',input:{ip:u.searchParams.get('ip')},target:{type:'direct'},config_generation:8,trace:[]}});
  return route.fulfill({json:name==='/flows'&&u.searchParams.get('kind')==='flow_observation'?makePage():makeData[name]??makePage()});
 });
 await page.goto(url);
 const check=async (slug)=>{
  const metrics=await page.evaluate(()=>({
   wide:document.documentElement.scrollWidth>innerWidth,
   nameless:[...document.querySelectorAll('main button,main input,main select')].filter(e=>e.getClientRects().length&&!e.textContent?.trim()&&!e.labels?.length&&!e.getAttribute('aria-label')&&!e.getAttribute('aria-labelledby')&&!e.getAttribute('title')&&e.tagName!=='SELECT').map(e=>e.outerHTML.slice(0,120)),
   alerts:[...document.querySelectorAll('[role=alert]')].filter(e=>e.getClientRects().length).map(e=>e.textContent),
  }));
  if(metrics.wide||metrics.nameless.length||metrics.alerts.length)defects.push([device,slug,metrics]);
  if(directory && device!=='narrow')await page.screenshot({path:join(directory, device+'-'+slug+'.png'),animations:'disabled'});
 };
 {
   const token=await page.getByLabel('Bearer token').boundingBox();
   assert.ok(token&&token.y<(width<1024?300:height*0.65));
   assert.equal(await page.getByLabel('API 基础地址').isVisible(),false);
   await page.getByText('API 地址 · 当前站点',{exact:true}).click();
   assert.equal(await page.getByLabel('API 基础地址').inputValue(),new URL(url).origin);
   await page.getByText('API 地址 · 当前站点',{exact:true}).click();
 }
 await page.getByLabel('Bearer token').fill('fixture-token');
 await check('login');
 await page.getByRole('button',{name:'连接网关'}).click();
 {
   const skip=page.getByRole('link',{name:'跳到主内容'});
   await page.getByRole('heading',{name:'网关概览',exact:true,level:1}).waitFor();
   assert.ok(!scripts.some(path => /ConfigPage|HostPage|TrafficPage/.test(path)), 'non-overview routes are not loaded on entry');
   await skip.focus();
   await page.keyboard.press('Enter');
   assert.equal(await page.evaluate(()=>document.activeElement.id),'main-content');
   assert.equal(new URL(page.url()).hash === '#main-content',false);
   if(width<1024){
    const opener=page.getByRole('button',{name:'打开导航'});
    await opener.click();
    await page.getByRole('dialog',{name:'主导航'}).waitFor();
    await page.keyboard.press('Escape');
    await page.getByRole('dialog',{name:'主导航'}).waitFor({state:'hidden'});
    assert.equal(await opener.evaluate(e=>document.activeElement===e),true);
   }
 }
 for(const [route,title] of Object.entries(routes)){
   current=route;
   await page.evaluate(r=>location.hash='#'+r,route);
   await page.getByRole('heading',{name:title,exact:true,level:1}).waitFor({timeout:4000}).catch(()=>errors.push([device,route,'missing h1 '+title]));
   await page.waitForTimeout(100);
   await check(route.slice(1)||'overview');
   const box = async (label) => {
     const field = page.locator('label').filter({ has: page.getByText(label, { exact: true }) }).locator('input, select');
     const control = page.getByLabel(label, { exact: true }).or(field);
     const result = await control.boundingBox({ timeout: 4000 });
     assert.ok(result, `${device} ${route}: missing visible ${label}`);
     return result;
   };
   const same = (a, b, key) => assert.ok(Math.abs(a[key] - b[key]) <= 1, `${device} ${route}: expected matching ${key}`);
   if (route === '/groups' && width >= 640) {
     const name = await box('策略组名称');
     const query = await page.getByRole('button', { name: '查询', exact: true }).boundingBox();
     same(name, query, 'y');
     same(name, query, 'height');
   }
   if (route === '/flows') {
     await page.getByText('高级筛选', { exact: true }).click();
     const first = await box('记录类型');
     const second = await box('协议');
     const generation = await box('指定配置版本');
     same(first, generation, 'width');
     if (width >= 640) same(first, second, 'y');
     else same(first, second, 'x');
     await check('flows-expanded-filters');
     await page.getByText('高级筛选', { exact: true }).click();
   }
   if (route === '/rules' && width >= 640) {
     const first = await box('配置代次');
     const second = await box('目标名称');
     same(first, second, 'y');
     same(first, second, 'height');
   }
   if (route === '/dhcp') {
     await page.getByText('更多筛选（MAC、类型、每页条数）', { exact: true }).click();
     const lan = await box('LAN 网络');
     const mac = await box('MAC 地址');
     const kind = await box('记录类型');
     same(lan, mac, 'x');
     same(lan, mac, 'width');
     if (width >= 640) same(mac, kind, 'y');
     else same(mac, kind, 'x');
     await check('dhcp-expanded-filters');
     await page.getByText('更多筛选（MAC、类型、每页条数）', { exact: true }).click();
   }
   if (route === '/traffic') {
     const before = await box('客户端 IP');
     await page.getByText('LAN 与节点筛选', { exact: true }).click();
     const after = await box('客户端 IP');
     const lan = await box('LAN');
     same(before, after, 'x');
     same(before, after, 'width');
     same(after, lan, 'x');
     if (width >= 640) same(after, lan, 'width');
     await check('traffic-expanded-filters');
     const domain = page.getByLabel('访问域名', { exact: true });
     await domain.fill('notfound.example');
     await page.getByRole('button', { name: '筛选访问目标', exact: true }).click();
     await page.getByText('模拟目标查询失败', { exact: true }).waitFor();
     assert.equal(await domain.inputValue(), 'notfound.example');
     if (directory && device !== 'narrow') {
       await page.screenshot({path:join(directory, device+'-traffic-failed-target.png'),animations:'disabled'});
     }
     await page.getByRole('button', { name: '清除目标筛选', exact: true }).click();
     assert.equal(await domain.inputValue(), '');
     await page.getByText('模拟目标查询失败', { exact: true }).waitFor({state:'hidden'});
     await page.getByRole('table').first().waitFor();
     await page.getByText('LAN 与节点筛选', { exact: true }).click();
   }
   if (route === '/config') assert.ok(scripts.some(path => path.includes('ConfigPage')), 'config page arrives on navigation');

   if(route==='/dns') for(const tab of ['响应缓存','DNS 上游','域名映射']){
     await page.getByRole('tab',{name:tab}).click();
     await page.waitForTimeout(75);
     await check('dns-'+tab);
   }
   if(route==='/activity'){
     const tabs=page.getByRole('tab');
     if(await tabs.count()>1){await tabs.nth(1).click();await check('activity-live');await tabs.nth(0).click();}
   }
 }
 {
  current='/traffic';
  await page.evaluate(()=>location.hash='#/traffic');
  await page.getByRole('heading',{name:'IPv4 总流量趋势'}).waitFor();
  await page.getByText('LAN 与节点筛选',{exact:true}).click();
  await page.getByLabel('代理节点',{exact:true}).selectOption({index:1});
  await page.getByText('IPv4 总量不按节点统计',{exact:true}).waitFor();
  assert.equal(await page.getByRole('heading',{name:'IPv4 总流量趋势'}).count(),0);
  await page.getByRole('heading',{name:'代理有效载荷趋势'}).waitFor();
  trafficError=true;
  await page.getByRole('button',{name:'刷新',exact:true}).click();
  await page.getByText(/上次成功读取/).waitFor();
  assert.equal(await page.getByText('采集正常',{exact:true}).count(),0);
  trafficError=false;
  await page.getByRole('button',{name:'重试',exact:true}).click();
  await page.getByText('采集正常',{exact:true}).waitFor();
  assert.equal(await page.getByText(/上次成功读取/).count(),0);
 }
 {
  current='/config';
  await page.evaluate(()=>location.hash='#/config');
  for(const mode of ['unchanged','published','restart','restore']){
   configMode=mode;
   await page.getByRole('button',{name:'校验服务器配置'}).click();
   await page.getByText('内容变化的规则集：fixture-set',{exact:true}).waitFor();
   await page.getByText('可能失效的持久选择：legacy',{exact:true}).waitFor();
   const submit=page.getByRole('button',{name:'审阅完成，提交生效'});
   if(mode==='restart'){
    assert.ok(await submit.isDisabled());
    await page.getByText(/整个候选无法热更新/).waitFor();
    continue;
   }
   await submit.click();
   await page.getByRole('button',{name:'确认提交',exact:true}).click();
   if(mode==='unchanged')await page.getByText('没有配置变化，仍是版本 7。',{exact:true}).waitFor();
   if(mode==='published'){await page.getByText('提交回执：版本 7 → 8。',{exact:true}).waitFor();await page.getByText('失效的持久选择：legacy',{exact:true}).waitFor();}
   if(mode==='restore'){await page.getByText(/已确认：已恢复先前的路由配置/).waitFor();await page.getByText(/未确认：候选短暂可见/).waitFor();}
  }
  assert.equal(writes.filter(v=>v.name==='/config/reload').length,3);
  for(const req of writes.filter(v=>v.name==='/config/reload'))assert.equal(req.key,'reload-'+req.body.candidate_id);
 }
 {
   current='/flows';
   await page.evaluate(()=>location.hash='#/traffic?lan=office&ip=10.0.0.10');
   const flowRequest=page.waitForRequest(req=>new URL(req.url()).pathname.endsWith('/flows'));
   await page.getByRole('link',{name:'查看该 IP 的当前连接'}).click();
   const params=new URL((await flowRequest).url()).searchParams;
   assert.equal(params.get('client_ip'),'10.0.0.10');
   assert.equal(params.has('lan'),false);
   assert.equal(params.has('from'),false);
   await page.getByText(/这里查询当前记录/).waitFor();
   if(width<1024)await page.getByRole('button',{name:/查看记录详情/}).click();
   else await page.getByRole('button',{name:'查看 fixture-tcp-1 的详情'}).click();
   await page.getByRole('heading',{name:'记录详情'}).waitFor();
   assert.equal(await page.evaluate(()=>document.activeElement.textContent),'记录详情');
   assert.match(await page.locator('main').innerText(),/实际叶节点\s+hk-primary/);
   const count=reads.filter(p=>p==='/rules/match').length;
   await page.getByRole('link',{name:'普通规则预览（不含设备固定出口）'}).click();
   await page.getByText(/只预览普通规则，不含设备固定出口/).waitFor();
   assert.equal(await page.getByLabel('目的 IPv4',{exact:true}).inputValue(),'192.0.2.8');
   assert.equal(reads.filter(p=>p==='/rules/match').length,count);
   const preview=page.waitForRequest(req=>new URL(req.url()).pathname.endsWith('/rules/match'));
   await page.getByRole('button',{name:'预览匹配'}).click();
   const q=new URL((await preview).url()).searchParams;
   assert.equal(q.get('resolve'),'false');
   assert.equal(q.get('dst_port'),'443');
   assert.equal(q.get('client_ip'),'10.0.0.10');
   assert.equal(q.has('domain'),false);
 }
 {
  current='/dns';
  await page.evaluate(()=>location.hash='#/dns');
  const mappings=page.getByRole('tab',{name:'域名映射'});
  const cache=page.getByRole('tab',{name:'响应缓存'});
  await mappings.focus();
  await page.keyboard.press('ArrowRight');
  assert.equal(await cache.evaluate(e=>document.activeElement===e),true);
  assert.equal(await mappings.getAttribute('aria-selected'),'true');
  await page.keyboard.press('Enter');
  await page.getByRole('tabpanel',{name:'响应缓存'}).waitFor();
  assert.equal(await cache.getAttribute('aria-selected'),'true');
  assert.equal(await mappings.getAttribute('tabindex'),'-1');
  current='/dhcp';
  await page.evaluate(()=>location.hash='#/dhcp');
  const revoke=page.getByRole('button',{name:'撤销租约'}).filter({visible:true}).first();
  if(width<640)await page.getByText('Studio Mac',{exact:true}).filter({visible:true}).click();
  await revoke.click();
  const cancel=page.getByRole('dialog').getByRole('button',{name:'取消',exact:true});
  assert.equal(await cancel.evaluate(e=>document.activeElement===e),true);
  await page.keyboard.press('Escape');
  await cancel.waitFor({state:'hidden'});
  assert.equal(await revoke.evaluate(e=>document.activeElement===e),true);
 }
 {
   current='/nodes';
   await page.evaluate(()=>location.hash='#/nodes');
   if (width<1024) {
    const nodeList=page.getByRole('list',{name:'节点状态'});
    const down=nodeList.getByRole('listitem').filter({hasText:'tokyo-backup'});
    await down.getByText('不可用',{exact:true}).waitFor();
    await down.getByText('模拟连接超时',{exact:true}).waitFor();
    await down.getByText('global',{exact:true}).waitFor();
    assert.ok((await down.boundingBox()).y<height);
    await down.getByText('探测时间、连接与流量',{exact:true}).click();
    await down.getByText('连续失败 3 次',{exact:true}).waitFor();
    assert.equal(await page.getByRole('table').count(),0);
   } else await page.getByRole('cell',{name:'hk-primary',exact:false}).first().waitFor();
   await page.getByRole('button',{name:'测速 tokyo-backup',exact:true}).click();
   const result=page.getByRole('region',{name:'节点测速结果'});
   await result.getByText('模拟探测确认不可达',{exact:true}).waitFor();
   assert.equal(await result.evaluate(e=>document.activeElement===e),true);
   assert.deepEqual(writes.filter(w=>w.name==='/nodes/tokyo-backup/healthcheck').map(w=>w.body),
     [{expected_generation:7}]);
   current='/traffic';
   await page.evaluate(()=>location.hash='#/traffic');
   await page.getByText('用量分布',{exact:true}).waitFor();
   assert.match(await page.locator('table').last().innerText(),/[0-9]+[.][0-9]%/);
   if(width<=390){
    const wrap=page.getByRole('region',{name:'客户端用量',exact:true});
    await wrap.focus();
    assert.equal(await wrap.getAttribute('tabindex'),'0');
    await page.keyboard.press('ArrowRight');
    await page.waitForFunction(()=>[...document.querySelectorAll('[role=region]')].some(e=>e.getAttribute('aria-label')==='客户端用量'&&e.scrollLeft>0));
   }
 }

 {
   current='/operations';
   await page.evaluate(()=>location.hash='#/config');
   configMode='published';
   await page.getByRole('button',{name:'校验服务器配置'}).click();
   await page.getByRole('button',{name:'审阅完成，提交生效'}).click();
   await page.getByRole('button',{name:'确认提交'}).click();
   await page.getByRole('link',{name:'查看持久操作'}).click();
   const details=page.getByRole('heading',{name:'操作详情',exact:true});
   await details.waitFor();
   assert.equal(await page.evaluate(()=>document.activeElement.textContent),'操作详情');
   assert.match(new URL(page.url()).hash,/id=fixture-reload/);
   await page.evaluate(()=>location.hash='#/operations?id=remote-fixture');
   const lookup=page.getByLabel('操作 ID',{exact:true});
   await page.waitForFunction(()=>[...document.querySelectorAll('main input')].some(e=>e.value==='remote-fixture'));
   assert.equal(await lookup.inputValue(),'remote-fixture');
   assert.equal(reads.filter(p=>p==='/operations/remote-fixture').length,0);
   await lookup.press('Enter');
   await details.waitFor();
   await page.getByText('remote-fixture',{exact:true}).first().waitFor();
   assert.ok(reads.includes('/operations/remote-fixture'));
   reads.splice(reads.indexOf('/operations/remote-fixture'),1);
 }
 {
   current='/groups';
   await page.evaluate(()=>location.hash='#/groups');
   await page.getByLabel('选择 global 的成员').selectOption('tokyo-backup');
   const select=await page.getByRole('button',{name:'应用选择',exact:true}).first();
   await select.click();
   let dialog=page.getByRole('dialog',{name:'切换策略组出口？'});
   await dialog.getByText('当前选择：hk-primary').waitFor();
   const numWrites=()=>writes.filter(w=>w.name==='/groups/global/selection').length;
   assert.equal(numWrites(),0);
   await page.keyboard.press('Escape');
   await select.click();
   await dialog.getByRole('button',{name:'确认更改策略'}).click();
   await page.getByText(/新连接将使用该选择/).waitFor();
   assert.equal(numWrites(),1);
   assert.deepEqual(writes.find(w=>w.name==='/groups/global/selection').body,
    {member:'tokyo-backup',expected_generation:7,expected_selection_revision:'1'});
   current='/dns';
   await page.evaluate(()=>location.hash='#/dns');
   const clear=page.getByRole('button',{name:'清理缓存',exact:true});
   await clear.click();
   dialog=page.getByRole('dialog',{name:'清理 DNS 响应缓存'});
   assert.ok(await dialog.getByRole('button',{name:'确认清理',exact:true}).isDisabled());
   await dialog.getByLabel('清理全部域名及记录类型').check();
   await dialog.getByText('范围：所有域名、所有记录类型。',{exact:true}).waitFor();
   await page.keyboard.press('Escape');
   await clear.click();
   assert.equal(await dialog.getByLabel('清理全部域名及记录类型').isChecked(),false);
   await dialog.getByLabel(/精确域名/).fill('example.test');
   await dialog.getByText('范围：example.test · 所有记录类型',{exact:true}).waitFor();
   await page.keyboard.press('Escape');
 }
 {
  current='/nodes';
  nodeMode='paged';
  await page.evaluate(()=>location.hash='#/nodes');
  await page.getByRole('button',{name:'下一页'}).click();
  await page.getByText(/第 2 页/).waitFor();
  await page.getByText('tokyo-backup',{exact:true}).filter({visible:true}).first().waitFor();
  nodeMode='failed';
  await page.getByRole('button',{name:'新快照'}).click();
  await page.getByText('模拟读取节点失败',{exact:true}).waitFor();
  await page.getByText(/第 2 页/).waitFor();
  await page.getByRole('button',{name:'上一页'}).click();
  await page.getByText(/第 1 页/).waitFor();
  await page.getByText('hk-primary',{exact:true}).filter({visible:true}).first().waitFor();
  await page.evaluate(()=>location.hash='#/connection');
  await page.getByRole('heading',{name:'连接设置'}).waitFor();
  await page.evaluate(()=>location.hash='#/nodes');
  await page.getByText('模拟读取节点失败',{exact:true}).waitFor();
  assert.equal(await page.getByText('没有匹配的节点',{exact:true}).count(),0);
  nodeMode='normal';
  await page.getByRole('button',{name:'重试',exact:true}).click();
  await page.getByText('hk-primary',{exact:true}).filter({visible:true}).first().waitFor();
 }
 await page.close();
}
} finally {
 await browser.close();
}
console.log(JSON.stringify({routes:1+Object.keys(routes).length,reads:[...new Set(reads)].sort(),errors,defects},null,2));
assert.equal(errors.length,0);
assert.equal(defects.length,0);
