'use strict'
const $ = id => document.getElementById(id)
const fields = $('planForm').elements
const txt = (id, text) => { $(id).textContent = text }
const show = (id, visible) => { $(id).hidden = !visible }
let serverOffset = 0
const date = seconds => seconds ? new Date((seconds+serverOffset)*1000).toISOString().slice(0,16).replace('T',' ') : '—'
function node(tag, text) {
  const el = document.createElement(tag)
  if (text !== undefined) el.textContent = text
  return el
}
function setVisible(input, visible) {
  input.type = visible ? 'text' : 'password'
  const button = input.nextElementSibling
  button.title = visible ? '隐藏密码' : '显示密码'
  button.setAttribute('aria-label',button.title)
}
function addEye(input) {
  const button = $('eye').content.firstElementChild.cloneNode(true)
  input.spellcheck = false
  input.autocapitalize = 'none'
  button.onclick = () => {
    if (input.hasAttribute('data-saved') && !input.value) return run(()=>revealSaved(input),$('planForm'))
    setVisible(input, input.type === 'password')
  }
  input.after(button)
}
function maskPasswords(event) {
  const root = event?.target || document
  root.querySelectorAll('.password input[type=text]').forEach(input => setVisible(input,false))
}
document.querySelectorAll('.password input').forEach(addEye)
document.addEventListener('submit',maskPasswords,true)
document.addEventListener('reset',maskPasswords,true)
let records = [], profiles = {}, selected, editing, command, timer, expireTimer, expiresAt = 0, session = 0, working = false
const active = () => records.find(r => r.id === selected)
function signOut() {
  session++
  expiresAt = 0
  $('secrets').replaceChildren()
  $('passwords').replaceChildren()
  $('planForm').reset()
  $('adminForm').reset()
  document.querySelectorAll('dialog[open]').forEach(d => d.close())
  records = []
  profiles = {}
  $('wifiInfo').replaceChildren()
  $('wifiProfile').replaceChildren()
  selected = null
  clearTimeout(expireTimer)
  $('accounts').replaceChildren()
  $('properties').replaceChildren()
  show('dashboard',false)
  show('toast',false)
  show('signin',true)
  $('admin').focus()
}
async function api(path, input) {
  const generation = session
  const response = await fetch('/api/' + path, {
    method: input === undefined ? 'GET' : 'POST',
    headers: {'X-ADCP':'1','Content-Type':'application/json'},
    body: input === undefined ? undefined : JSON.stringify(input)
  })
  if (generation !== session) throw Error('登录已失效')
  if (response.status === 401) {
    signOut()
    throw Error(path === 'login' ? '管理口令不正确' : '登录会话无效或已过期，请重新登录')
  }
  if (!response.ok) throw Error((await response.text()).slice(0,200) || '请求失败')
  const remaining = Number(response.headers.get('X-ADCP-Session-Ms'))
  if (remaining > 0) {
    expiresAt = Math.min(expiresAt || Infinity, Date.now()+remaining)
    clearTimeout(expireTimer)
    expireTimer = setTimeout(signOut,Math.max(0,expiresAt-Date.now()))
  }
  const result = await response.json()
  if (generation !== session) throw Error('登录已失效')
  return result
}
function notify(text) {
  clearTimeout(timer)
  txt('toast',text)
  show('toast',true)
  timer = setTimeout(() => show('toast',false),5500)
}
async function run(action,form) {
  if (working) return
  working = true
  const error = form?.querySelector('.error')
  if (error) error.textContent = ''
  const buttons = [...document.querySelectorAll('button:enabled')]
  buttons.forEach(b => b.disabled = true)
  try { await action() }
  catch(e) {
    if (error && form.getClientRects().length) error.textContent = e.message
    else notify(e.message)
  } finally {
    buttons.forEach(b => b.disabled = false)
    working = false
  }
}
function state(r) {
  if (r.pending) return ['attention','待核实']
  if (r.report.needs_password || r.report.notification_failed || r.wifi?.error) return ['attention','需处理']
  if (!r.plan.enabled) return ['','已暂停']
  return ['good','自动改密中']
}
function renderWifi(r) {
  const w = r.wifi
  const options = Object.entries(profiles)
  show('wifi',!!w || options.length>0)
  const picker = $('wifiProfile')
  picker.replaceChildren(new Option('不同步',''))
  for (const [id,name] of options) {
    const taken = records.some(other=>other.id!==r.id && other.wifi?.uuid===id)
    const option = new Option(name+(taken?'（已绑定）':''),id)
    option.disabled = taken
    picker.add(option)
  }
  if (w && !profiles[w.uuid]) picker.add(new Option('已失去授权',w.uuid))
  picker.value = w?.uuid || ''
  const info = $('wifiInfo')
  info.replaceChildren()
  if (w) {
    const state = w.error || (w.retry ? '等待同步' : w.synced ? '已同步' : '等待首次同步')
    const detail = node('dd',state)
    if (w.error) detail.className='failed'
    info.append(node('dt','同步状态'),detail,node('dt','上次成功'),node('dd',date(w.synced)))
    if (w.retry) info.append(node('dt','下次重试'),node('dd',r.pending || r.report.needs_password ? '等待确认域密码' : date(w.retry)))
  }
  show('wifiInfo',!!w)
  const update = () => {
    document.querySelector('[data-act="sync-wifi"]').hidden = !w || !profiles[w.uuid] || picker.value!==w.uuid || r.pending || r.report.needs_password
    document.querySelector('[data-act="bind-wifi"]').hidden = picker.value===(w?.uuid || '')
  }
  picker.onchange = update
  update()
}
function render() {
  txt('stats',records.length+' 个账户 · '+ records.filter(r=>r.plan.enabled && !r.pending).length+' 个自动改密 · '+records.filter(r=>r.pending).length+' 个待核实')
  show('layout',records.length > 0)
  show('empty',records.length === 0)
  if (!records.length) return
  if (!active()) selected = records[0].id
  $('accounts').replaceChildren(...records.map(r => {
    const b = node('button'), mark = node('i'), text = node('span')
    b.setAttribute('aria-current',String(selected===r.id))
    mark.className = state(r)[0]
    text.append(node('b',r.plan.user),node('small',r.plan.domain))
    b.append(mark,text)
    b.onclick = () => { selected = r.id; render() }
    return b
  }))
  const r = active(), p = r.plan, report = r.report
  const [color,status] = state(r)
  $('badge').className = 'badge '+color
  txt('badge', status)
  txt('user',p.user+' @ '+p.domain)
  txt('host',p.host+' · '+fields.protocol.querySelector('option[value="'+p.protocol+'"]').textContent)
  const remaining = Math.ceil((report.expiry - Date.now()/1000)/86400)
  txt('remaining',!report.expiry ? '—' : remaining<=0 ? '已过期' : '剩余 '+remaining+' 天')
  txt('expiry',date(report.expiry))
  txt('due',r.pending ? '待核实' : p.enabled ? (report.due ? date(report.due) : '待检查') : '已暂停')
  txt('schedule','提前 '+p.days+' 天 · '+p.time)
  txt('queue',p.mode==='random'?'随机生成':r.remaining+' 组')
  txt('serial','已改密 '+report.serial+' 次')
  $('status').className = 'notice '+color
  txt('status',report.status+(report.notification_failed?' · 企业微信通知发送失败':''))
  const rows = [
    ['检查间隔','每 '+p.interval+' 小时'],
    ['上次检查',date(report.checked)],
    ['下次检查',p.enabled && !r.pending ? (report.next ? date(report.next) : '等待任务调度') : '—'],
    ['域上次改密',date(report.last_set)],
    ['本服务改密',date(report.changed)],
    ['密码策略',report.policy||'等待查询'],
    ['企业微信',r.webhook?'已配置':'未配置']
  ]
  $('properties').replaceChildren(...rows.flatMap(([key,value])=>[node('dt',key),node('dd',value)]))
  renderWifi(r)
  show('normal',!r.pending)
  show('resolve',r.pending)
  show('edit',!r.pending)
  document.querySelector('[data-act="delete"]').hidden = r.pending
  document.querySelector('[data-act="pause"]').hidden = !p.enabled
}
async function load() {
  const snapshot = await api('accounts')
  serverOffset = snapshot.offset
  records = snapshot.accounts
  profiles = snapshot.wifi_profiles || {}
  txt('version','v'+snapshot.version)
  txt('clock','服务器 '+snapshot.time)
  show('dashboard',true)
  show('signin',false)
  render()
}
$('loginForm').onsubmit = e => {
  e.preventDefault()
  run(async()=>{
    const token = $('admin').value
    $('admin').value = ''
    await api('login',{token})
    await load()
  },e.target)
}
$('logout').onclick = () => run(async()=>{try{await api('logout',{})}finally{signOut()}})
$('refresh').onclick = () => run(load)
$('changeAdmin').onclick = () => $('adminDialog').showModal()
$('adminDialog').onclose = () => {
  $('adminForm').reset()
  $('adminForm').querySelector('.error').textContent = ''
}
$('adminForm').onsubmit = e => {
  e.preventDefault()
  run(async()=>{
    const next = $('newAdmin').value
    if (next !== $('repeatAdmin').value) throw Error('两次输入的新口令不一致')
    await api('password',{new_token:next})
    signOut()
    notify('管理口令已修改，请使用新口令登录')
  },e.target)
}

async function revealSaved(field){
  const account=editing
  const result=await api('accounts/'+account.id+'/reveal-queue',{revision:account.revision})
  if(document.hidden || !field.isConnected || editing!==account || !field.hasAttribute('data-saved')) return
  field.value=result.queue[field.dataset.saved]
  setVisible(field,true)
}
function clearSavedPasswords(){
  for(const input of $('passwords').querySelectorAll('input')){
    if(input.hasAttribute('data-saved')) input.value=''
    if(input.type==='text') setVisible(input,false)
  }
}
function passwordRow(index){
  if ($('passwords').childElementCount>=100) return
  const row = node('div'), field = node('div'), input = node('input'), remove = node('button','移除')
  input.type='password'
  input.placeholder='输入一组待用密码'
  input.autocomplete='new-password'
  input.maxLength=256
  if(index===undefined) input.required=true
  else {
    input.dataset.saved=index
    input.placeholder='••••••••'
    input.oninput=()=>{
      delete input.dataset.saved
      input.required=true
      input.placeholder='输入一组待用密码'
    }
  }
  remove.type='button'
  remove.onclick=()=>row.remove()
  row.className='row'
  field.className='password'
  field.append(input)
  addEye(input)
  row.append(field,remove)
  $('passwords').append(row)
}
function modeChanged(){
  const random = fields.mode.value==='random'
  const visible = !random || editing?.remaining>0
  show('preset',visible)
  show('randomHelp',random)
  txt('queueHelp',random?'随机模式下保留队列，不使用待用密码。':'从上至下依次使用，成功后出队，用完暂停。')
  for(const input of $('passwords').querySelectorAll('input')) input.disabled=!visible
}
function protocolChanged(){
  txt('protocolHelp',fields.protocol.value==='sasl'
    ? '通过 Kerberos 认证，查询和改密均使用签名加密的 LDAP 389。请确保能解析域控、找到 KDC 且系统时间同步。'
    : '查询使用 LDAPS 636。域控证书必须受服务器信任，且主机名与证书匹配。')
}
function openEditor(record){
  editing=record
  $('planForm').reset()
  $('planForm').querySelector('.error').textContent=''
  $('passwords').replaceChildren()
  txt('editorTitle',record?'编辑账户':'添加域账户')
  for (const [key,value] of Object.entries(record?.plan || {})) {
    if(key==='enabled') fields.enabled.checked=value
    else fields[key].value=value
  }
  fields.domain.readOnly=fields.user.readOnly=!!record
  fields.current.required=!record||record.report.needs_password
  fields.current.placeholder=fields.current.required?'输入当前密码':'留空保持不变，更换域控时必填'
  fields.webhook.placeholder=record?.webhook?'已设置，留空保持不变':'机器人 key 或完整 Webhook 地址'
  show('clearRow',record?.webhook)
  if(record) {
    for(let i=0;i<record.remaining;i++) passwordRow(i)
  } else passwordRow()
  protocolChanged()
  modeChanged()
  $('editor').showModal()
}
$('more').onclick=()=>passwordRow()
fields.mode.onchange=modeChanged
fields.protocol.onchange=protocolChanged
$('add').onclick=$('first').onclick=()=>openEditor(null)
$('edit').onclick=()=>openEditor(active())
document.querySelectorAll('[data-close]').forEach(el=>el.onclick=()=>el.closest('dialog').close())
$('editor').onclose=()=>{ $('planForm').reset(); $('passwords').replaceChildren(); editing=null }
$('planForm').onsubmit=e=>{
  e.preventDefault()
  run(async()=>{
    const p = {domain:fields.domain.value.trim(),host:fields.host.value.trim(),user:fields.user.value.trim(),
      time:fields.time.value,interval:+fields.interval.value,days:+fields.days.value,
      mode:fields.mode.value,protocol:fields.protocol.value,enabled:fields.enabled.checked}
    const queue = $('preset').hidden ? null : [...$('passwords').querySelectorAll('input')].map(
      el=>el.hasAttribute('data-saved') ? Number(el.dataset.saved) : el.value)
    const body = {plan:p,current:fields.current.value||null,revision:editing?.revision||0,
      webhook:fields.clearHook.checked?'':fields.webhook.value||null,
      queue}
    const result = await api(editing?'accounts/'+editing.id+'/edit':'accounts',body)
    selected = result.id || editing?.id || selected
    $('editor').close()
    await load()
    notify('账户设置已保存')
  },e.target)
}

const prompts = {
  'bind-wifi':['保存 Wi-Fi 绑定',''],
  'sync-wifi':['立即同步 Wi-Fi','用当前已保存的域密码更新 Wi-Fi。不会向域控提交改密请求。'],
  change:['立即改密','将跳过计划时间，按当前设置提交一次改密。其他设备保存的密码也需要更新。'],
  delete:['删除账户','将删除本服务保存的账户、密码和计划，不会删除域账户。'],
  applied:['确认新密码生效','待确认密码将成为当前密码。队列模式下消费一组，自动改密保持暂停。'],
  unchanged:['确认原密码有效','丢弃待确认记录，保留原密码和队列，自动改密保持暂停。']
}
async function act(cmd){
  const r=active()
  const input={revision:r.revision}
  if (cmd==='bind-wifi') input.wifi=$('wifiProfile').value
  const result=await api('accounts/'+r.id+'/'+cmd,input)
  if(cmd==='reveal'){
    if(document.hidden) return
    txt('actionTitle','查看密码')
    txt('actionHelp',r.plan.user+' @ '+r.plan.domain)
    $('actionForm').querySelector('.error').textContent=''
    show('proceed',false)
    txt('cancel','关闭')
    for (const [key,name] of [['current','当前记录'],['pending','待核实的新密码']]) {
      if (!result[key]) continue
      const label=node('label',name), input=node('input')
      input.readOnly=true
      input.value=result[key]
      label.append(input)
      $('secrets').append(label)
    }
    show('secrets',true)
    $('confirm').showModal()
    return
  }
  $('confirm').close()
  await load()
  notify(result.message||'操作已完成')
}
function confirmAction(cmd){
  command=cmd
  if(['check','pause','reveal'].includes(cmd)) return run(()=>act(cmd))
  const [title,help]=prompts[command]
  const target=profiles[$('wifiProfile').value]
  const detail=command==='bind-wifi'
    ? (target?'绑定 '+target+'，从下一次改密成功后开始同步。':'解除绑定并取消同步重试，保留 Wi-Fi 当前密码。')
    : command==='sync-wifi' ? target+' · '+help : help
  txt('actionTitle',title)
  txt('actionHelp',active().plan.user+' @ '+active().plan.domain+' · '+detail)
  txt('cancel','取消')
  show('proceed',true)
  $('actionForm').querySelector('.error').textContent=''
  $('confirm').showModal()
}
document.querySelectorAll('[data-act]').forEach(el=>el.onclick=()=>confirmAction(el.dataset.act))
$('actionForm').onsubmit=e=>{
  e.preventDefault()
  run(()=>act(command),e.target)
}
$('confirm').onclose=()=>{
  $('secrets').replaceChildren()
  show('secrets',false)
  $('actionForm').reset()
}
document.addEventListener('visibilitychange',()=>{
  if(expiresAt && Date.now()>=expiresAt) return signOut()
  if(!document.hidden) return
  maskPasswords()
  clearSavedPasswords()
  if($('confirm').open && !$('secrets').hidden) $('confirm').close()
})
setInterval(()=>{
  if(!working&&!document.hidden&&!$('dashboard').hidden&&!document.querySelector('dialog[open]')&&$('wifiProfile').value===(active()?.wifi?.uuid||'')) run(load)
},60000)
load().catch(signOut)
