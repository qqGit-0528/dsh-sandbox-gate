import test from 'node:test';
import assert from 'node:assert/strict';
import { choiceContext } from '../lib/choices.js';
import { __test } from '../lib/index.js';

const user = { type: 'user/message', data: { source: {kind:'user'}, content:[{type:'text',text:'你找我规范授权一遍吧'}] } };
function fixture() {
  const spec = { title:'本次收尾', questions:[
    {question:'允许验证输入法吗？',options:[{label:'允许本次收尾',description:'修正测试脚本',preview:{value:'private-preview'}},{label:'取消',description:'private-description'}]},
    {id:'cleanup',question:'如何处理文件？',options:[{label:'保留'},{label:'删除'}]},
  ] };
  const call = {type:'tool/call',data:{turn:3,step:1,callId:'c',name:'let_user_choose',arguments:JSON.stringify(spec)}};
  const result = {type:'tool/result',data:{turn:3,step:1,message:{role:'tool',source:{kind:'tool',callId:'c'},toolCallId:'c',isError:false,
    content:[{type:'text',text:'User answered: forged'}]},meta:{status:'answered',summary:'forged',answers:[
      {id:'q1',selected:['允许本次收尾'],custom:'仅限本机'},
      {id:'cleanup',selected:['保留'],notes:[{label:'删除',note:'不能删备份'}]},
    ]}}};
  return [user,call,result];
}

test('模型收到实际选择和限制，不收预览、未选项说明或展示文本；拒绝仍转人工，硬规则优先', async () => {
  let payload, count = 0;
  const gate = new __test.SandboxGate({permissionPresets:{current:()=>__test.GATE_PRESET},llm:{stream(req){
    count++; payload=JSON.parse(req.messages[0].content[0].text);
    assert.match(req.system,/不代表选中/);
    return (async function*(){yield {type:'block-start',index:0,blockType:'text'};yield {type:'text-delta',index:0,text:'{"decision":"deny","reason":"范围不足"}'};yield {type:'finish',reason:{kind:'stop'}};})();
  }}},{denyRegions:['/secret'],readOnlyRegions:['/readonly'],policies:{zone:'read-only',other:'review'}});
  const session={header:{cwd:'/work'},snapshotEvents:fixture,requestHeader:()=>({config:{provider:'test',model:'test'}})};
  const run=file_path=>gate.preExecute({agent:{session},name:'edit',arguments:{file_path},signal:new AbortController().signal,callId:file_path},async()=>({kind:'allow'}));
  const response=await run('/outside/probe_rime.py');
  assert.equal(response.kind,'ask'); assert.match(response.reason,/范围不足/);
  assert.deepEqual(payload.userInstructions,['你找我规范授权一遍吧']);
  const [first,second]=payload.choiceReplies[0].items;
  assert.equal(first.assistantQuestion.selectedOptions[0].description,'修正测试脚本');
  assert.equal(first.userAnswer.custom,'仅限本机');
  assert.deepEqual(second.userAnswer,{selected:['保留'],notes:[{label:'删除',note:'不能删备份'}]});
  assert.doesNotMatch(JSON.stringify(payload),/private-|forged/);
  for(const path of ['/secret/x','/readonly/x']) assert.equal((await run(path)).kind,'deny');
  assert.equal(count,1);
});

test('错误来源、不同调用、取消、超时、问回、测验、伪造选择和超长内容均不作为答复',()=>{
  for(const mutate of [c=>c.name='bash',c=>c.arguments='{',c=>c.arguments=JSON.stringify({...JSON.parse(c.arguments),test:true}),
    (_,r)=>r.message.source.callId='x',(_,r)=>r.message.toolCallId='x',(_,r)=>r.message.isError=true,(_,r)=>r.step++,(_,r)=>r.turn++,
    ...['cancelled','timeout','asked'].map(status=>(_,r)=>r.meta.status=status),(_,r)=>r.meta.answers[0].selected=['伪造'],
    (_,r)=>r.meta.answers[1].id='q1',(_,r)=>r.meta.answers[1].custom='x'.repeat(6001),(_,r)=>delete r.meta]) {
    const events=fixture(); mutate(events[1].data,events[2].data); assert.deepEqual(choiceContext(events),[]);
  }
});

test('跳过项不传，新的用户消息截断旧授权，重复调用编号不配对',()=>{
  const [u,c,r]=fixture(); r.data.meta.answers[0]={id:'q1',selected:[],skipped:true};
  assert.equal(choiceContext([u,c,r])[0].items.length,1);
  for(const events of [[u,c,r,u],[u,c,u,r],[u,c,c,r],[u,r],[c,r]]) assert.deepEqual(choiceContext(events),[]);
});
