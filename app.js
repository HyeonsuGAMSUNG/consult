/* HS 상담 보드
 * - data/leads.enc.json : 상담 명단 전체(AES-GCM, 비밀번호로 잠금). 공개 저장소라 평문은 절대 올리지 않음.
 * - data/admin.enc.json : 같은 비밀번호로 잠근 GitHub 토큰. 있으면 비밀번호만으로 편집·저장 가능.
 * - 저장 = GitHub API로 최신 파일을 다시 받아 → 내 변경(ops)만 얹어 → 다시 잠가서 커밋. 동시에 여러 명이 고쳐도 서로 덮어쓰지 않음.
 */
(function(){
'use strict';
// 브라우저가 예전 화면을 기억하고 있거나 화면을 오래 켜 뒀으면 새 버전으로 바꿔 열기
function newer(){
  var s = document.querySelector('script[src*="app.js?v="]'), my = s && +(s.getAttribute('src').match(/v=(\d+)/)||[])[1]; if(!my) return;
  fetch('index.html?t='+Date.now(), {cache:'no-store'}).then(function(r){ return r.text(); }).then(function(x){
    var n = +(x.match(/app\.js\?v=(\d+)/)||[])[1]; if(n>my && location.search!=='?v='+n && !OPS.length && !SAVING && !openId && !document.querySelector('.modal') && !(DATA && /^(TEXTAREA|INPUT|SELECT)$/.test((document.activeElement||{}).tagName||''))) location.replace(location.pathname+'?v='+n);
  }).catch(function(){});
}
newer();
var GH = {owner:'HyeonsuGAMSUNG', repo:'consult', branch:'main'};
var DATA_PATH = 'data/leads.enc.json', ADMIN_PATH = 'data/admin.enc.json';
var LS_PW = 'consult_pw_v1', LS_BY = 'consult_by_v1', LS_FRESH = 'consult_fresh_v1';
var STATUSES = ['신규','부재중','재연락','무료특강 후 재연락','원데이 구매·재연락','2기 희망','상담 완료','전환','거절','수신거부','번호오류','종료(부재 4회+)'];
var ST_HUE = {'신규':210,'부재중':28,'재연락':50,'무료특강 후 재연락':265,'원데이 구매·재연락':175,'2기 희망':190,'상담 완료':100,'전환':140};   // 없는 상태(거절·종료 등)는 회색
var DONE = {'거절':1,'수신거부':1,'번호오류':1,'종료(부재 4회+)':1,'2기 희망':1,'상담 완료':1,'전환':1};

var PW = null, TOKEN = null, DATA = null, SHA = null, OPS = [];
var view = {camp:'', status:'', owner:'', q:'', today:false, sort:'', dir:1, statSel:''};
var $ = function(s, r){ return (r||document).querySelector(s); };
function esc(s){ return String(s==null?'':s).replace(/[&<>"]/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]; }); }
function today(){ var d = new Date(); d.setMinutes(d.getMinutes()-d.getTimezoneOffset()); return d.toISOString().slice(0,10); }
function toast(t){ var e = $('#toast'); e.textContent = t; e.hidden = false; clearTimeout(e._t); e._t = setTimeout(function(){ e.hidden = true; }, 3800); }

// ---------- 암호 ----------
function u8b64(u){ var s=''; for(var i=0;i<u.length;i++) s+=String.fromCharCode(u[i]); return btoa(s); }
function b64u8(b){ var s=atob(b), u=new Uint8Array(s.length); for(var i=0;i<s.length;i++) u[i]=s.charCodeAt(i); return u; }
function utf8b64(str){ return u8b64(new TextEncoder().encode(str)); }
function b64utf8(b){ return new TextDecoder().decode(b64u8(b.replace(/\s/g,''))); }
function key(pw, salt, n){
  return crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']).then(function(km){
    return crypto.subtle.deriveKey({name:'PBKDF2', salt:salt, iterations:n, hash:'SHA-256'}, km, {name:'AES-GCM', length:256}, false, ['encrypt','decrypt']);
  });
}
function enc(text, pw){
  var salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12)), n = 600000;
  return key(pw, salt, n).then(function(k){ return crypto.subtle.encrypt({name:'AES-GCM', iv:iv}, k, new TextEncoder().encode(text)); })
    .then(function(b){ return {s:u8b64(salt), i:u8b64(iv), c:u8b64(new Uint8Array(b)), n:n}; });
}
function dec(blob, pw){
  return key(pw, b64u8(blob.s), blob.n||600000).then(function(k){ return crypto.subtle.decrypt({name:'AES-GCM', iv:b64u8(blob.i)}, k, b64u8(blob.c)); })
    .then(function(b){ return new TextDecoder().decode(b); });
}

// ---------- GitHub ----------
function gh(path, o){
  o = o || {};
  var h = {'Accept':'application/vnd.github+json', 'Authorization':'Bearer '+TOKEN};
  if(o.body) h['Content-Type'] = 'application/json';
  return fetch('https://api.github.com/repos/'+GH.owner+'/'+GH.repo+path, {method:o.method||'GET', headers:h, body:o.body, cache:'no-store'});
}
function ghGet(path){
  return gh('/contents/'+path+'?ref='+GH.branch).then(function(r){
    if(r.status===404) return null;
    if(r.status===401||r.status===403) throw new Error('토큰 권한이 없거나 만료됐어요. [전체 명단] 맨 아래 [저장 토큰 바꾸기]에 새 토큰을 넣어 주세요.');
    if(!r.ok) throw new Error(path+' 읽기 실패 ('+r.status+')');
    return r.json();
  }).then(function(j){ return j ? {sha:j.sha, text:b64utf8(j.content)} : null; });
}
function ghPut(path, text, sha, msg){
  var body = {message:msg, content:utf8b64(text), branch:GH.branch}; if(sha) body.sha = sha;
  return gh('/contents/'+path, {method:'PUT', body:JSON.stringify(body)}).then(function(r){
    if(r.status===409||r.status===422) { var e = new Error('conflict'); e.conflict = true; throw e; }
    if(r.status===401||r.status===403) throw new Error('토큰 권한이 없거나 만료됐어요. [전체 명단] 맨 아래 [저장 토큰 바꾸기]에 새 토큰을 넣어 주세요.');
    if(!r.ok) throw new Error('저장 실패 ('+r.status+')');
    return r.json();
  });
}
function device(){
  var ua = navigator.userAgent||'';
  return (/Mobile|Android|iPhone|iPad/.test(ua)?'모바일':'PC')+'·'+(/Windows/.test(ua)?'Windows':/Android/.test(ua)?'Android':/iPhone|iPad/.test(ua)?'iOS':/Mac OS X/.test(ua)?'Mac':'기타');
}

// ---------- 불러오기 ----------
function fetchServed(path){
  return fetch(path+'?v='+Date.now(), {cache:'no-store'}).then(function(r){ return r.ok ? r.json() : null; }).catch(function(){ return null; });
}
function loadData(){
  // 토큰이 있으면 GitHub에서 바로(항상 최신), 없으면 사이트 파일(+방금 이 기기에서 저장한 값)
  if(TOKEN) return ghGet(DATA_PATH).then(function(f){ SHA = f.sha; return dec(JSON.parse(f.text), PW); });
  return fetchServed(DATA_PATH).then(function(blob){
    var fresh = null; try{ fresh = JSON.parse(localStorage.getItem(LS_FRESH)||'null'); }catch(e){}
    if(fresh && Date.now()-fresh.t < 5*60000 && fresh.blob) blob = fresh.blob;
    if(!blob) throw new Error('데이터 파일을 못 읽었어요');
    return dec(blob, PW);
  });
}
function unlock(pw, remember){
  PW = pw;
  return loadData().then(function(txt){
    DATA = JSON.parse(txt);
    if(remember) try{ localStorage.setItem(LS_PW, pw); }catch(e){}
    return fetchServed(ADMIN_PATH).then(function(ab){
      if(!ab || TOKEN) return;
      return dec(ab, pw).then(function(t){ TOKEN = t; return loadData().then(function(txt2){ DATA = JSON.parse(txt2); }); }).catch(function(){});
    });
  });
}

// ---------- 변경(ops) ----------
function findLead(d, id){ for(var i=0;i<d.leads.length;i++) if(d.leads[i].id===id) return d.leads[i]; return null; }
function applyOp(d, op){
  var l = op.id ? findLead(d, op.id) : null;
  if(op.t==='set' && l){ l[op.f] = op.v; l.updated = op.at; }
  else if(op.t==='addC' && l){
    l.contacts = l.contacts||[];
    if(op.c.id && l.contacts.some(function(c){ return c.id===op.c.id; })) return;   // 재시도해도 두 번 안 들어가게
    var at = l.contacts.length; while(at>0 && op.c.date && l.contacts[at-1].date > op.c.date) at--;   // 지난 날짜 기록은 날짜 순서 자리에
    l.contacts.splice(at, 0, op.c); l.updated = op.at;
  }
  else if(op.t==='setC' && l){ (l.contacts||[]).forEach(function(c){ if(c.id===op.cid){ c[op.f] = op.v; if(c.k) c.result = (c.r||c.k)+(c.sms?' (문자 남김)':'')+(c.note?' · '+c.note:''); } }); l.updated = op.at; }
  else if(op.t==='who'){ d.counselors = op.v; }
  else if(op.t==='delC' && l){ l.contacts = l.contacts.filter(function(c){ return op.c.id ? c.id!==op.c.id : !(c.date===op.c.date && c.result===op.c.result && (c.by||'')===(op.c.by||'')); }); l.updated = op.at; }
  else if(op.t==='add'){ if(!findLead(d, op.lead.id)) d.leads.push(op.lead); }
  else if(op.t==='del'){ d.leads = d.leads.filter(function(x){ return x.id!==op.id; }); }
  else if(op.t==='camp'){ d.campaigns = d.campaigns||[]; if(!d.campaigns.some(function(c){ return c.id===op.camp.id; })) d.campaigns.push(op.camp); }
}
function saveUI(text, off){ ['#btnSave','#dSave'].forEach(function(s){ var b = $(s); if(b){ b.textContent = text; b.disabled = off; } }); }
function push(op){
  op.at = today();
  OPS.push(op); applyOp(DATA, op);
  saveUI('저장 ('+OPS.length+')', false);
}
var SAVING = false, AGAIN = false;
function uid(){ return Date.now().toString(36)+Math.random().toString(36).slice(2,6); }
function save(quiet){
  if(!OPS.length || !TOKEN) return;
  if(SAVING){ AGAIN = true; return; }
  SAVING = true;
  saveUI('저장 중…', true);
  var n = OPS.length, ops = OPS.slice();
  var attempt = function(left){
    return ghGet(DATA_PATH).then(function(f){
      return dec(JSON.parse(f.text), PW).then(function(txt){
        var d = JSON.parse(txt);
        ops.forEach(function(op){ applyOp(d, op); });
        d.savedAt = new Date().toISOString();
        var out = JSON.stringify(d);
        return enc(out, PW).then(function(blob){
          return ghPut(DATA_PATH, JSON.stringify(blob)+'\n', f.sha, 'consult: 상담 기록 '+n+'건 저장 ('+device()+')').then(function(j){
            SHA = j.content.sha; OPS = OPS.slice(n); OPS.forEach(function(op){ applyOp(d, op); }); DATA = d;
            try{ localStorage.setItem(LS_FRESH, JSON.stringify({t:Date.now(), blob:blob})); }catch(e){}
          });
        });
      });
    }).catch(function(e){ if(e.conflict && left>0) return attempt(left-1); throw e; });
  };
  attempt(3).then(function(){
    SAVING = false; LOADED = Date.now();
    saveUI(OPS.length ? '저장 ('+OPS.length+')' : '저장', !OPS.length); if(!quiet) toast('저장했어요 ('+n+'건). 다른 사람이 고친 내용도 같이 합쳐졌어요.'); render(); if(openId) openLead(openId);
    if(AGAIN){ AGAIN = false; save(quiet); }
  }).catch(function(e){ SAVING = false; AGAIN = false; saveUI('저장 ('+OPS.length+')', false); toast('저장이 안 됐어요. 위쪽 [저장]을 다시 눌러 주세요. '+(e.message||'')); });
}
window.addEventListener('beforeunload', function(e){ if(OPS.length){ e.preventDefault(); e.returnValue = ''; } });

// ---------- 계산 ----------
function lastC(l){ var c = l.contacts||[]; for(var i=c.length-1;i>=0;i--) if(c[i].date||c[i].result) return c[i]; return null; }
function campName(id){ var c = (DATA.campaigns||[]).filter(function(x){ return x.id===id; })[0]; return c ? c.name : id; }
function scoped(){ return DATA.leads.filter(function(l){ return !view.camp || l.campaign===view.camp; }); }
function filtered(){
  var q = view.q.trim().toLowerCase(), qd = q.replace(/\D/g,''), t = today();
  var a = scoped().filter(function(l){
    if(view.status && l.status!==view.status) return false;
    if(view.statSel && bucketOf(l)!==view.statSel) return false;
    if(view.owner && (l.owner||'')!==view.owner) return false;
    if(view.today && !(l.next && l.next<=t && !DONE[l.status])) return false;
    if(q){
      var hay = (l.name+' '+l.memo+' '+l.email+' '+l.group+' '+(l.contacts||[]).map(function(c){return c.result;}).join(' ')).toLowerCase();
      if(hay.indexOf(q)<0 && !(qd.length>=3 && String(l.phone).replace(/\D/g,'').indexOf(qd)>=0)) return false;
    }
    return true;
  });
  if(view.sort){
    var f = view.sort, val = function(l){ return f==='last' ? ((lastC(l)||{}).date||'') : f==='status' ? STATUSES.indexOf(l.status) : (l[f]==null?'':l[f]); };
    a.sort(function(x,y){ var p = val(x), q2 = val(y); return (p<q2?-1:p>q2?1:0)*view.dir; });
  }
  return a;
}
function bucketOf(l){
  if(l.status==='전환') return 'conv';
  if(DONE[l.status]) return 'done';
  return 'todo';
}

// ---------- 그리기 ----------
function badge(st){ var h = ST_HUE[st]; return '<span class="badge'+(h==null?' off':'')+'"'+(h==null?'':' style="--h:'+h+'"')+'>'+esc(st)+'</span>'; }
function render(){
  document.body.classList.toggle('editing', !!TOKEN);
  document.body.classList.toggle('tab-today', TAB==='today');
  document.querySelectorAll('#tabs button').forEach(function(b){ b.classList.toggle('on', b.getAttribute('data-t')===TAB); });
  $('#vToday').hidden = TAB!=='today'; $('#vAll').hidden = TAB!=='all';
  renderList();
  var camps = DATA.campaigns||[];
  $('#camps').innerHTML = '<button data-c="" class="'+(view.camp?'':'on')+'">전체<small>'+DATA.leads.length+'</small></button>'
    + camps.map(function(c){ var n = DATA.leads.filter(function(l){ return l.campaign===c.id; }).length;
      return '<button data-c="'+c.id+'" class="'+(view.camp===c.id?'on':'')+'">'+esc(c.name)+'<small>'+n+'</small></button>'; }).join('');
  var s = scoped(), t = today();
  var cnt = function(f){ return s.filter(f).length; };
  var due = cnt(function(l){ return l.next && l.next<=t && !DONE[l.status]; });
  $('#stats').innerHTML = [
    ['', '총 인원', s.length], ['todo', '연락 할 인원', cnt(function(l){ return bucketOf(l)==='todo'; })],
    ['done', '연락 끝(거절·종료·2기)', cnt(function(l){ return bucketOf(l)==='done'; })], ['conv', '전환(구매)', cnt(function(l){ return bucketOf(l)==='conv'; })],
    ['due', '오늘까지 연락', due]
  ].map(function(x){ return '<div class="stat'+(view.statSel===x[0]&&x[0]?' sel':'')+(x[0]==='due'&&view.today?' sel':'')+'" data-b="'+x[0]+'"><b>'+x[2]+'</b><span>'+x[1]+'</span></div>'; }).join('');
  var owners = {}; DATA.leads.forEach(function(l){ if(l.owner) owners[l.owner]=1; });
  var fo = $('#fOwner'), cur = fo.value;
  fo.innerHTML = '<option value="">담당 전체</option>'+Object.keys(owners).sort().map(function(o){ return '<option>'+esc(o)+'</option>'; }).join(''); fo.value = cur;
  var rows = filtered();
  $('#count').textContent = rows.length+'명';
  $('#tbl tbody').innerHTML = rows.map(function(l){
    var lc = lastC(l), tel = String(l.phone||'').replace(/[^\d+]/g,'');
    var over = l.next && l.next<=t && !DONE[l.status];
    return '<tr tabindex="0" data-id="'+esc(l.id)+'"'+(DONE[l.status]&&l.status!=='전환'&&l.status!=='2기 희망'?' class="done"':'')+'><td><div class="nm">'+esc(l.name)+'</div><div class="camp">'+esc(campName(l.campaign))+'</div></td>'
      + '<td><a class="tel" href="tel:'+esc(tel)+'" onclick="event.stopPropagation()">'+esc(l.phone)+'</a></td>'
      + '<td>'+badge(l.status)+(l.miss?'<span class="miss">부재 '+l.miss+'회</span>':'')+'</td>'
      + '<td class="last">'+(lc ? '<div class="d">'+esc((lc.date||'').slice(5).replace('-','/'))+'</div><div class="t" title="'+esc(lc.result)+'">'+esc(lc.result)+'</div>' : '')+(l.purchases&&l.purchases.length ? '<div class="bought">구매: '+esc(l.purchases.map(function(p){ return p.item; }).join(', '))+'</div>' : '')+'</td>'
      + '<td>'+(l.next?'<span class="next'+(over?' overdue':'')+'">'+esc(l.next.slice(5).replace('-','/'))+'</span>':'')+'</td><td>'+esc(l.owner)+'</td></tr>';
  }).join('') || '<tr><td colspan="6" class="none">조건에 맞는 사람이 없어요</td></tr>';
  $('#exported').textContent = DATA.savedAt ? '마지막 저장 '+DATA.savedAt.slice(0,16).replace('T',' ')+' (UTC)' : '엑셀에서 가져옴 '+(DATA.exportedAt||'');
  var chip = $('#modeChip');
  chip.textContent = TOKEN ? '편집 가능' : '보기 전용'; chip.className = 'chip'+(TOKEN?' on':'');
  document.body.classList.toggle('editing', !!TOKEN);
}

// ---------- 신규 상담 진행현황 (명단에서 체크) ----------
// 명단에 오른 사람 = l.queue(배정일, 하루 10명)가 있는 사람. qo = 그날 순서, queueFrom = 명단 받은 날(이후 기록이 1차, 2차, 3차… 칸).
// 배정일이 지났는데 기록이 없으면 '밀림'으로 남아 다음 날 할 사람에 더해짐.
// 기록: {id, date, at, by, k:'상담 완료'|'부재중'|'다음에 연락', r:결과(선택), note, next, ps/pn/pm: 누르기 전 상태(취소용)}
var resF = '', shown = {}, TAB = 'today', LOADED = Date.now(), flt = 'due', wq = '', kept = {}, more = {}, saveT = null;
var KINDS = ['상담 완료','부재중','다음에 연락'];
var RES = {'무료특강 안내':'무료특강 후 재연락','무료특강 후 고민':'무료특강 후 재연락','2기 희망':'2기 희망','구매':'전환','거절':'거절','수신거부':'수신거부','기타':'상담 완료'};
var FLT = [['due','오늘 할 사람'],['','전체'],['new','상담 전'],['again','다시 연락'],['done','상담 완료'],['today','오늘 상담한 사람']];
// 누구 몫인가: 상담이 끝났으면 마지막으로 상담한 사람, 아니면 담당자. 차례가 됐는데 담당이 없으면 누구에게나 보임(놓치지 않게)
function mine(l, n){ var a = rounds(l), last = a.length ? a[a.length-1].by : '', w = stateOf(l)==='done' ? last||l.owner : l.owner||last; return w===n || (!w && dueNow(l)); }
function inWho(l, n, f){ return !n || (f==='today' ? rounds(l).some(function(c){ return c.date===today() && c.by===n; }) : mine(l, n)); }
function md(d){ return d.slice(5).replace('-','/'); }
function digits(s){ return String(s||'').replace(/\D/g,''); }
function kindOf(c){ if(c.k) return c.k; var t = String(c.result||''); return /^부재/.test(t) ? '부재중' : /^재연락/.test(t) ? '다음에 연락' : '상담 완료'; }
function rounds(l){ return (l.contacts||[]).filter(function(c){ return l.queue && c.date>=(l.queueFrom||l.queue); }); }
// 다음 연락일: 일정을 안 잡았으면(auto) 다음 근무일로 자동
var HOLI = {'01-01':1,'03-01':1,'05-05':1,'06-06':1,'08-15':1,'10-03':1,'10-09':1,'12-25':1};
function nextWork(d){ var p = d.split('-'), x = new Date(Date.UTC(p[0], p[1]-1, Number(p[2]))), s; do { x.setUTCDate(x.getUTCDate()+1); s = x.toISOString().slice(0,10); } while(x.getUTCDay()%6===0 || HOLI[s.slice(5)]); return s; }
function dueDate(l){ var s = stateOf(l); return DONE[l.status] ? '' : s==='new' ? l.queue : s==='again' ? (l.next||'') : ''; }
function dueNow(l){ var d = dueDate(l); return !!d && d<=today(); }
function stateOf(l){ var a = rounds(l); if(!a.length) return 'new'; return kindOf(a[a.length-1])!=='상담 완료' && !DONE[l.status] ? 'again' : 'done'; }
var NEXTDAY = '';   // 오늘 할 사람이 없으면 다음 배정일의 10명을 미리 보여줌
function inFlt(l, f){ return !f || (f==='due' ? (NEXTDAY ? dueDate(l)===NEXTDAY : dueNow(l)) : f==='today' ? rounds(l).some(function(c){ return c.date===today(); }) : stateOf(l)===f); }
function autosave(){ clearTimeout(saveT); saveT = setTimeout(function(){ save(true); }, 1500); }
function setL(id, f, v){ var l = findLead(DATA, id); if(l && l[f]!==v) push({t:'set', id:id, f:f, v:v}); }
function setC(id, cid, f, v){
  var last = OPS[OPS.length-1];
  if(!SAVING && last && last.t==='setC' && last.cid===cid && last.f===f){ last.v = v; applyOp(DATA, last); }   // 타자 칠 때마다 쌓이지 않게
  else push({t:'setC', id:id, cid:cid, f:f, v:v});
  autosave();
}
function opts(list, cur){ return (cur && list.indexOf(cur)<0 ? list.concat([cur]) : list).map(function(x){ return '<option'+(x===cur?' selected':'')+'>'+esc(x)+'</option>'; }).join(''); }
// 강의 이름과 날짜·금액 나누기: '강의 (11/17, 27,000원)' / '[11월 18일] 특강'
function split(x){
  var m = x.match(/^(.*) \((\d+\/\d+)(?:, (.+))?\)$/); if(m) return [m[1], m[2]+(m[3]?' · '+m[3]:'')];
  m = x.match(/^\[(\d+)[월月]\s*(\d+)[일日][^\]]*\]\s*(.+)$/); if(m) return [m[3], ('0'+m[1]).slice(-2)+'/'+('0'+m[2]).slice(-2)];
  return [x, ''];
}
// 메모 형식: 자유 메모 / [1순위 · 추천: AI 아티스트 · 문자 동의] / 유료: 강의 (날짜, 금액) / 무료: 특강
function infoHtml(l){
  var paid = [], free = [], txt = [], rec = '', no = false;
  String(l.memo||'').split('\n').forEach(function(x){
    var m = x.match(/^\[\d순위 · (?:추천: )?(.+?) · 문자 (.+)\]$/);
    if(m){ rec = m[1]==='둘 다' ? 'AI 아티스트 + 정규(글로벌)' : m[1]; no = m[2]==='미동의'; }
    else if(/^유료: /.test(x)) paid.push(x.slice(4)); else if(/^무료: /.test(x)) free.push(x.slice(4)); else if(x.trim()) txt.push(x);
  });
  (l.purchases||[]).forEach(function(p){ if(!paid.some(function(x){ return x.indexOf(p.item)>=0; })) paid.push(p.item+' ('+md(p.date)+', '+Number(p.amount||0).toLocaleString()+'원)'); });
  var chips = function(a, k){ return '<div class="crs '+k+'">'+a.map(function(x){ var p = split(x); return '<div><span>'+esc(p[0])+'</span>'+(p[1]?'<em>'+esc(p[1])+'</em>':'')+'</div>'; }).join('')+'</div>'; };
  var pre = (l.contacts||[]).filter(function(c){ return rounds(l).indexOf(c)<0 && c.result; }).pop(), open = !!shown[l.id];
  var note = (txt.length ? '<p>'+esc(txt.join('\n'))+'</p>' : '') + (pre ? '<p class="pre">이전 기록 '+esc(pre.date?md(pre.date)+' ':'')+esc(pre.result)+'</p>' : '');
  var sum = ['구매 '+paid.length, '특강 '+free.length].concat(note ? ['메모'] : []).join(' · ');
  return { head: (no ? '<p class="nosms">광고 문자 수신 미동의</p>' : '') + '<button class="infob" data-info aria-expanded="'+open+'">'+(open ? '강의 정보 접기 ▴' : '강의 정보 보기 ▾')+'<small>'+sum+'</small></button>',
    body: !open ? '' : '<div class="info"><div>'
      + '<h4>'+(l.status==='전환'?'':'이전에 ')+'구매한 강의 '+(paid.length ? paid.length+'개</h4>'+chips(paid, 'paid') : '없음</h4>')
      + (rec && l.status!=='전환' ? '<p class="rec">'+(rec==='판단 어려움' ? '상담 때 권할 강의: <b>통화해 보고 정하기</b>' : '상담 때 권할 강의 (아직 구매 안 함): <b>'+esc(rec)+'</b>')+'</p>' : '') + note
      + '</div><div><h4>들은 무료특강 '+(free.length ? free.length+'개</h4>'+chips(free, 'free') : '없음</h4>')+'</div></div>' };
}
// 상담 완료한 사람의 최종 결과: 카드 맨 위에 크게
var TONE = {'구매':'buy','2기 희망':'want','무료특강 안내':'free','무료특강 후 고민':'free','거절':'no','수신거부':'no'};
function lastRes(l){ var a = rounds(l), c = a[a.length-1]; return stateOf(l)!=='done' || !c ? '' : l.status==='전환' ? '구매' : kindOf(c)==='상담 완료' ? (c.r||'결과 미입력') : l.status; }
function outHtml(l, off){
  var r = lastRes(l), a = rounds(l), c = a[a.length-1]; if(!r) return '';
  return '<div class="out '+(r==='결과 미입력'?'todo':TONE[r]||'etc')+'"><span class="buyq">'+(r==='구매' ? '✓ 상담 후 구매함' : r==='결과 미입력' ? '결과를 골라 주세요' : '상담 후 구매 안 함')+'</span>'
    + (kindOf(c)==='상담 완료' && c.id ? '<select data-c="'+esc(c.id)+'" data-f="r" aria-label="상담 결과"'+off+'><option value="">결과 선택</option>'+opts(Object.keys(RES), c.r)+'</select>' : '<b>'+esc(r)+'</b>')+'</div>';
}
// 상담 내용: 요약이 있으면 요약만 보이고 원문은 눌러서 펼침
function noteHtml(c, dis){
  var note = String((c.k ? c.note : c.result)||''), big = !!shown[c.id], id = esc(c.id);
  var sum = !c.id || (!c.sum && !big && note.length<=60 && note.indexOf('\n')<0) ? '' : '<textarea class="sum" data-c="'+id+'" data-f="sum" rows="1" aria-label="요약" placeholder="한 줄 요약 (적으면 카드에 요약만 보여요)"'+dis+'>'+esc(c.sum)+'</textarea>';
  if(c.sum && note && !big) return sum+'<button class="full" data-full="'+id+'" aria-expanded="false">상담 내용 전체 보기 ▾</button>';
  return sum+'<textarea data-c="'+id+'" data-f="note" rows="2" aria-label="상담 내용" placeholder="'+(c.r==='구매'?'어떤 강의를 샀는지 적어 주세요':'상담 내용')+'"'+dis+'>'+esc(note)+'</textarea>'+(c.sum && note ? '<button class="full" data-full="'+id+'" aria-expanded="true">상담 내용 접기 ▴</button>' : '');
}
function rowHtml(l, n){
  var a = rounds(l), st = stateOf(l), t = today(), off = TOKEN ? '' : ' disabled';
  var open = st!=='done' || more[l.id], info = infoHtml(l);
  return '<div class="who"><span class="no">'+n+'</span><div><button class="nmb" data-open>'+esc(l.name||'이름 없음')+'</button><a class="tel" href="tel:'+esc(digits(l.phone))+'">'+esc(l.phone)+'</a>'+(l.score!=null?'<span class="score">'+l.score+'점</span>':'')+(l.join?'<span class="joined">가입 '+esc(l.join.slice(2).replace(/-/g,'.'))+'</span>':'')+(l.owner || TOKEN ? '<label class="own'+(l.owner?'':' no-own')+'">담당 <select data-own aria-label="담당자"'+off+'><option value="">미정</option>'+opts(DATA.counselors||[], l.owner)+'</select></label>' : '')+info.head+'</div></div><div class="rds">'+outHtml(l, off)
    + a.map(function(c, i){
        var k = kindOf(c), last = i===a.length-1, dis = c.id ? off : ' disabled';
        return '<div class="rd '+(k==='상담 완료'?'ok':'wait')+'"><div class="rh"><b>'+(i+1)+'차</b><span class="kd">'+(k==='상담 완료'?'✓ ':'')+esc(k)+'</span>'+(k==='상담 완료' && c.id && !(last && st==='done') ? '<select class="res" data-c="'+esc(c.id)+'" data-f="r" aria-label="결과"'+dis+'><option value="">결과 (선택)</option>'+opts(Object.keys(RES), c.r)+'</select>' : '')+'<span class="dt">'+esc(md(c.date))+'</span>'
          + '<select data-c="'+esc(c.id)+'" data-f="by" aria-label="상담자"'+dis+'>'+(c.by?'':'<option value="">상담자</option>')+opts(DATA.counselors||[], c.by)+'</select>'+(last && c.k ? '<button class="undo" data-undo="'+esc(c.id)+'"'+off+'>취소</button>' : '')+'</div>'
          + noteHtml(c, dis)+'<div class="rf">'
          + (k==='상담 완료' ? ''
              : (k==='부재중' && c.id ? '<label class="chk"><input type="checkbox" data-c="'+esc(c.id)+'" data-f="sms"'+(c.sms?' checked':'')+dis+'>문자 남김</label>' : '')
                + (k==='다음에 연락' && last && c.k ? '<span class="seg"><button data-auto="1" aria-pressed="'+!!c.auto+'" class="'+(c.auto?'on':'')+'"'+dis+'>미정</button><button data-auto="" aria-pressed="'+!c.auto+'" class="'+(c.auto?'':'on')+'"'+dis+'>일정 잡음</button></span>' : '')
                + (k==='다음에 연락' && last && c.k && !c.auto
                    ? '<span class="when2"><input type="date" aria-label="다음 연락 날짜" data-c="'+esc(c.id)+'" data-f="next" value="'+esc(c.next)+'"'+dis+'><input type="time" aria-label="다음 연락 시간" data-c="'+esc(c.id)+'" data-f="nt" value="'+esc(c.nt)+'"'+dis+'></span>'
                    : c.next && !(last && DONE[l.status]) ? '<span class="nx">'+esc(md(c.next))+(c.nt?' '+esc(c.nt):'')+(last?'에 다시 나와요':' 예정')+'</span>' : ''))
          + '</div></div>';
      }).join('')
    + (open ? '<div class="rd slot"><div class="rh"><b>'+(a.length+1)+'차</b>'+(st==='new' ? (l.queue<t ? '<span class="overdue">'+esc(md(l.queue))+' 밀림</span>' : '<span class="dt">'+(l.queue===t?'오늘 배정':esc(md(l.queue))+' 배정')+'</span>') : st==='again' && l.next && l.next<=t ? '<span class="overdue">'+(l.next<t ? esc(md(l.next))+' 밀림' : '오늘 '+esc(l.nextAt||'')+' 다시 연락')+'</span>' : '')+'</div>'+KINDS.map(function(k){ return '<button data-k="'+k+'"'+off+'>'+k+'</button>'; }).join('')+'</div>'
            : '<button class="again" data-more'+off+'>+ '+(a.length+1)+'차</button>')
    + '</div>'+info.body;
}
function fit(ta){ if(window.CSS && CSS.supports('field-sizing','content')) return; ta.style.height = 'auto'; ta.style.height = ta.scrollHeight+2+'px'; }
document.addEventListener('input', function(e){ if(e.target.matches && e.target.matches('#work textarea')) fit(e.target); });
function typing(li){ var a = document.activeElement; return !!a && li.contains(a) && (a.tagName==='TEXTAREA' || a.type==='date' || a.type==='time'); }
function renderList(force){
  var all = DATA.leads.filter(function(l){ return l.queue; }).sort(function(a,b){ return a.queue<b.queue?-1:a.queue>b.queue?1:(a.qo||0)-(b.qo||0); }), t = today(), names = DATA.counselors||[], me = names.indexOf(by())<0 ? '' : by(), scope = all.filter(function(l){ return inWho(l, me, ''); });
  NEXTDAY = '';
  if(!scope.some(dueNow)) NEXTDAY = scope.map(dueDate).filter(Boolean).sort()[0]||'';
  $('#viewOnly').hidden = !!TOKEN;
  // 이름 옆 숫자 = 그 사람이 연락한 인원
  $('#whoList').innerHTML = names.map(function(n){
    var a = all.filter(function(l){ return rounds(l).length && mine(l, n); }), d = a.filter(function(l){ return stateOf(l)==='done'; }).length, td = all.filter(function(l){ return inWho(l, n, 'today') && inFlt(l, 'today'); }).length;
    return '<button data-n="'+esc(n)+'" role="checkbox" aria-checked="'+(n===me)+'" class="nmchk'+(n===me?' on':'')+'"><i>'+(n===me?'✓':'')+'</i><span>'+esc(n)+' <b>'+a.length+'명</b><small>오늘 '+td+' · 완료 '+d+' · 다시 연락 '+(a.length-d)+'</small></span></button>'; }).join('')+'<button class="edit-only" data-edit>'+(names.length?'이름 추가·삭제':'+ 상담자 이름 넣기')+'</button>';
  $('#flts').innerHTML = FLT.map(function(f){ return '<button data-v="'+f[0]+'" class="'+(flt===f[0]?'on':'')+'">'+(f[0]==='due' && NEXTDAY ? '먼저 할 사람 ('+md(NEXTDAY)+')' : f[1])+' <b>'+all.filter(function(l){ return inFlt(l, f[0]) && inWho(l, me, f[0]); }).length+'</b></button>'; }).join('');
  // 상담 완료에서만: 결과별 인원
  var fin = scope.filter(function(l){ return stateOf(l)==='done'; }), cnt = {}; fin.forEach(function(l){ var x = lastRes(l); cnt[x] = (cnt[x]||0)+1; });
  if(flt!=='done') resF = '';
  $('#resBar').hidden = flt!=='done' || !fin.length;
  $('#resBar').innerHTML = ['구매'].concat(Object.keys(cnt).filter(function(x){ return x!=='구매'; }).sort(function(a,b){ return cnt[b]-cnt[a]; })).map(function(x){ return '<button data-r="'+esc(x)+'" aria-pressed="'+(resF===x)+'" class="'+(x==='결과 미입력'?'todo':TONE[x]||'etc')+(resF===x?' on':'')+'"><b>'+(cnt[x]||0)+'</b>'+esc(x)+'</button>'; }).join('');
  var q = wq.trim().toLowerCase(), qd = digits(q), num = {};
  // 방금 체크한 사람은 필터를 다시 누를 때까지 그 자리에 둠(내용을 이어서 적을 수 있게)
  var rows = all.filter(function(l){ return (inFlt(l, flt) && (!resF || lastRes(l)===resF) && inWho(l, me, flt) || kept[l.id]) && (!q || String(l.name).toLowerCase().indexOf(q)>=0 || (qd.length>=3 && digits(l.phone).indexOf(qd)>=0)); });
  if(flt==='due') rows = rows.map(function(l, i){ return [stateOf(l)==='again' && l.nextAt && l.next<=t && !kept[l.id] ? l.nextAt : '99', i, l]; }).sort(function(a,b){ return a[0]<b[0]?-1:a[0]>b[0]?1:a[1]-b[1]; }).map(function(x){ return x[2]; });
  rows.forEach(function(l, i){ num[l.id] = i+1; });
  var ul = $('#work'), old = {}, ids = rows.map(function(l){ return l.id; }).join('|');
  Array.prototype.forEach.call(ul.children, function(li){ old[li.getAttribute('data-id')] = li; });
  $('#workEmpty').hidden = !!rows.length;
  $('#workEmpty').textContent = all.length ? (me ? me+' 상담자에게 해당하는 사람이 없어요. 이름을 한 번 더 누르면 전체가 보여요.' : '해당하는 사람이 없어요.') : '아직 명단이 없어요. 명단을 받으면 여기에 떠요.';
  var nodes = rows.map(function(l){
    var li = old[l.id] || document.createElement('li'), html = rowHtml(l, num[l.id]);
    if(li._h!==html && (force===l.id || !typing(li))){ li.setAttribute('data-id', l.id); li.innerHTML = html; li._h = html; }
    li.className = 's-'+stateOf(l)+(lastRes(l) ? ' t-'+(lastRes(l)==='결과 미입력'?'todo':TONE[lastRes(l)]||'etc') : '');
    return li;
  });
  if(ul._ids!==ids){ if(typing(ul)) return; ul._ids = ids; ul.textContent = ''; nodes.forEach(function(li){ ul.appendChild(li); }); }
  Array.prototype.forEach.call(ul.querySelectorAll('textarea'), fit);
}
function check(id, k){
  var l = findLead(DATA, id), who = by(); if(!l || !TOKEN) return;
  if(!who || (DATA.counselors||[]).indexOf(who)<0){ var w = $('#whoBar'); w.classList.add('need'); w.scrollIntoView({block:'nearest'}); return toast('먼저 위에서 상담자 이름을 눌러 주세요'); }
  var now = new Date(), c = {id:uid(), date:today(), at:('0'+now.getHours()).slice(-2)+':'+('0'+now.getMinutes()).slice(-2), by:who, k:k, result:k, note:'', next:'', ps:l.status, pn:l.next||'', pa:l.nextAt||'', pm:l.miss||0};
  kept[id] = 1; shown[c.id] = 1; delete more[id];
  push({t:'addC', id:id, c:c});
  if(k==='부재중'){ var m = c.pm+1; setL(id, 'miss', m); setL(id, 'status', m>=4 ? '종료(부재 4회+)' : '부재중'); if(m>=4) toast('부재 4회째라 종료로 표시했어요. 더 연락하려면 옆의 + 버튼을 누르세요'); }
  else setL(id, 'status', k==='다음에 연락' ? '재연락' : '상담 완료');
  if(k!=='상담 완료' && !DONE[l.status]){ c.auto = true; c.next = nextWork(today()); }
  setL(id, 'next', c.next); if(l.nextAt) setL(id, 'nextAt', ''); if(!l.owner) setL(id, 'owner', who);
  autosave(); renderList(id);
  var ta = $('#work textarea[data-f=note][data-c="'+c.id+'"]'); if(ta) ta.focus({preventScroll:true});
}
function undo(id, cid){
  var l = findLead(DATA, id), c = l && l.contacts.filter(function(x){ return x.id===cid; })[0]; if(!c) return;
  if(c.note && !confirm('적은 상담 내용도 같이 지워져요. 취소할까요?\n'+c.note)) return;
  kept[id] = 1;
  push({t:'delC', id:id, c:{id:c.id}});
  setL(id, 'status', c.ps||'신규'); setL(id, 'miss', c.pm||0); setL(id, 'next', c.pn||''); if((l.nextAt||'')!==(c.pa||'')) setL(id, 'nextAt', c.pa||'');
  autosave(); renderList(id);
}
function editNames(){
  var m = modal('<h3>상담자 이름</h3><div class="hint">한 줄에 한 명씩 적어 주세요. 적은 이름이 위에 버튼으로 나와요.</div><textarea id="wN" rows="6">'+esc((DATA.counselors||[]).join('\n'))+'</textarea><div class="btns"><button id="wX">닫기</button><button class="pri" id="wOk">저장</button></div>');
  m.querySelector('#wN').focus();
  m.querySelector('#wX').onclick = function(){ m.remove(); };
  m.querySelector('#wOk').onclick = function(){
    var seen = {}, v = m.querySelector('#wN').value.split(/[\n,]/).map(function(x){ return x.trim(); }).filter(function(x){ return x && !seen[x] && (seen[x] = 1); });
    push({t:'who', v:v}); autosave(); m.remove(); render();
  };
}
function refresh(){   // 다른 사람이 체크한 것 가져오기
  if(!DATA || OPS.length || SAVING || Date.now()-LOADED < 30000 || typing($('#work'))) return;
  LOADED = Date.now(); newer();
  loadData().then(function(txt){ if(OPS.length || SAVING) return; DATA = JSON.parse(txt); render(); }).catch(function(){});
}
document.addEventListener('visibilitychange', function(){ if(!document.hidden) refresh(); });
setInterval(function(){ if(!document.hidden) refresh(); }, 60000);

// ---------- 상세 ----------
var openId = null;
function by(){ try{ return localStorage.getItem(LS_BY)||''; }catch(e){ return ''; } }
function openLead(id){
  var l = findLead(DATA, id); if(!l) return; openId = id;
  var d = $('#drawer'); d.hidden = false;
  d.innerHTML = '<h2>'+esc(l.name)+' '+badge(l.status)+'<span class="x"><button class="pri edit-only" id="dSave"'+(OPS.length?'':' disabled')+'>저장'+(OPS.length?' ('+OPS.length+')':'')+'</button> <button id="dX">닫기</button></span></h2>'
    + '<div class="muted">'+esc(campName(l.campaign))+' · '+esc(l.group)+'</div>'
    + (l.purchases||[]).map(function(p){ return '<div class="buy">구매 '+esc(p.date)+' · '+esc(p.item)+' · '+Number(p.amount||0).toLocaleString()+'원'+(p.buyer&&p.buyer!==l.name?' (실구매자 '+esc(p.buyer)+')':'')+'</div>'; }).join('')
    + '<div class="grid2">'
    + '<label>상태<select data-f="status">'+STATUSES.concat(STATUSES.indexOf(l.status)<0?[l.status]:[]).map(function(s){ return '<option'+(s===l.status?' selected':'')+'>'+esc(s)+'</option>'; }).join('')+'</select></label>'
    + '<label>다음 연락일<input type="date" data-f="next" value="'+esc(l.next)+'"></label>'
    + '<label>전화<input type="text" data-f="phone" value="'+esc(l.phone)+'"></label>'
    + '<label>담당 상담자<input type="text" data-f="owner" value="'+esc(l.owner)+'" placeholder="예: 노성은"></label>'
    + '<label>이름<input type="text" data-f="name" value="'+esc(l.name)+'"></label>'
    + '<label>이메일<input type="text" data-f="email" value="'+esc(l.email)+'"></label>'
    + '<label>부재 횟수<input type="number" min="0" data-f="miss" value="'+(l.miss||0)+'"></label>'
    + '<label>그룹<input type="text" data-f="group" value="'+esc(l.group)+'"></label>'
    + '</div>'
    + '<label class="fld">메모 (관심사·안내한 내용·특이사항)<textarea data-f="memo">'+esc(l.memo)+'</textarea></label>'
    + '<div class="sec">상담 기록 '+(l.contacts||[]).length+'건</div>'
    + '<ul class="tl">'+(l.contacts||[]).map(function(c, i){ return '<li><span class="d">'+esc(c.date)+'</span><span class="r">'+esc(c.result)+(c.by?' <span class="by">· '+esc(c.by)+'</span>':'')+'</span><button class="edit-only" data-del="'+i+'">삭제</button></li>'; }).join('')+'</ul>'
    + '<div class="add-c edit-only">'
    + '<div class="quick">'+['부재중','통화 연결','문자 발송','카톡 발송','재연락 요청','무료특강 안내','거절'].map(function(q){ return '<button data-q="'+q+'">'+q+'</button>'; }).join('')+'</div>'
    + '<div class="row"><input type="date" id="cDate" value="'+today()+'"><input type="text" id="cBy" placeholder="상담자" value="'+esc(by())+'" style="width:100px"></div>'
    + '<textarea id="cRes" placeholder="통화 내용 (예: 통화 연결, 2기 관심 있음 · 1월에 다시 연락 원함)"></textarea>'
    + '<div class="row"><button class="pri" id="cAdd">기록 추가</button><span class="muted">추가 후 위쪽 [저장]을 눌러야 모두에게 반영돼요</span></div>'
    + '</div>'
    + '<div class="edit-only" style="margin-top:24px"><button id="dDel">이 리드 삭제</button></div>';
  $('#dX').onclick = closeLead; $('#dSave').onclick = function(){ save(); };
  d.querySelectorAll('[data-f]').forEach(function(el){
    el.addEventListener('change', function(){
      var f = el.getAttribute('data-f'), v = f==='miss' ? Number(el.value||0) : el.value;
      if(l[f]===v) return;
      push({t:'set', id:l.id, f:f, v:v}); render();
      if(f==='status') openLead(l.id);
    });
  });
  d.querySelectorAll('[data-q]').forEach(function(b){ b.onclick = function(){ var r = $('#cRes'); r.value = b.getAttribute('data-q') + (r.value ? ', '+r.value : ''); r.focus(); }; });
  d.querySelectorAll('[data-del]').forEach(function(b){ b.onclick = function(){
    var c = l.contacts[Number(b.getAttribute('data-del'))];
    if(c && confirm('이 기록을 지울까요?\n'+c.date+' '+c.result)){ push({t:'delC', id:l.id, c:{id:c.id, date:c.date, result:c.result, by:c.by||''}}); render(); openLead(l.id); }
  }; });
  var add = $('#cAdd');
  if(add) add.onclick = function(){
    var res = $('#cRes').value.trim(); if(!res) return toast('통화 내용을 적어 주세요');
    var who = $('#cBy').value.trim(); try{ localStorage.setItem(LS_BY, who); }catch(e){}
    push({t:'addC', id:l.id, c:{id:uid(), date:$('#cDate').value||today(), result:res, by:who}});
    if(/^부재/.test(res)){
      var m = (l.miss||0)+1; push({t:'set', id:l.id, f:'miss', v:m});
      if(m>=4 && !DONE[l.status]) { push({t:'set', id:l.id, f:'status', v:'종료(부재 4회+)'}); toast('부재 4회째라 종료로 바꿨어요 (상태에서 되돌릴 수 있어요)'); }
      else if(l.status==='신규') push({t:'set', id:l.id, f:'status', v:'부재중'});
    } else if(/^거절/.test(res) && !DONE[l.status]) push({t:'set', id:l.id, f:'status', v:'거절'});
    else if(/^재연락 요청/.test(res) && (l.status==='신규'||l.status==='부재중')) push({t:'set', id:l.id, f:'status', v:'재연락'});
    if(who && !l.owner) push({t:'set', id:l.id, f:'owner', v:who});
    render(); openLead(l.id);
  };
  var del = $('#dDel');
  if(del) del.onclick = function(){ if(confirm(l.name+' 리드를 삭제할까요? (저장해야 반영)')){ push({t:'del', id:l.id}); closeLead(); render(); } };
}
function closeLead(){ openId = null; $('#drawer').hidden = true; }

// ---------- 새 리드 ----------
function modal(html){
  var bg = document.createElement('div'); bg.className = 'modal-bg';
  bg.innerHTML = '<div class="modal">'+html+'</div>';
  bg.addEventListener('click', function(e){ if(e.target===bg) bg.remove(); });
  document.body.appendChild(bg); return bg;
}
function addLead(){
  var m = modal('<h3>리드 추가</h3>'
    + '<div class="grid2"><label>이름<input id="nN"></label><label>전화<input id="nP" placeholder="010-0000-0000"></label>'
    + '<label>광고/그룹<select id="nC">'+(DATA.campaigns||[]).map(function(c){ return '<option value="'+c.id+'"'+(c.id===view.camp?' selected':'')+'>'+esc(c.name)+'</option>'; }).join('')+'<option value="__new">+ 새 광고 만들기</option></select></label>'
    + '<label>이메일<input id="nE"></label></div>'
    + '<label class="fld">새 광고 이름 (새로 만들 때만)<input id="nCN" placeholder="예: AI 아티스트 2기 [잠재고객]"></label>'
    + '<label class="fld">메모<textarea id="nM"></textarea></label>'
    + '<div class="btns"><button id="nX">취소</button><button class="pri" id="nOk">추가</button></div>');
  m.querySelector('#nX').onclick = function(){ m.remove(); };
  m.querySelector('#nOk').onclick = function(){
    var name = m.querySelector('#nN').value.trim(), phone = m.querySelector('#nP').value.trim();
    if(!name && !phone) return toast('이름이나 전화를 적어 주세요');
    var camp = m.querySelector('#nC').value;
    if(camp==='__new'){
      var cn = m.querySelector('#nCN').value.trim(); if(!cn) return toast('새 광고 이름을 적어 주세요');
      camp = 'c'+Date.now().toString(36);
      push({t:'camp', camp:{id:camp, name:cn, period:today().slice(5)+'~', cpl:null, course:''}});
    }
    var lead = {id:camp+'-'+Date.now().toString(36), campaign:camp, name:name, phone:phone, email:m.querySelector('#nE').value.trim(),
      status:'신규', miss:0, group:'직접 추가 '+today().slice(5), contacts:[], memo:m.querySelector('#nM').value.trim(), next:'', owner:'', purchases:[], updated:today()};
    push({t:'add', lead:lead}); m.remove(); render(); openLead(lead.id);
  };
}

// ---------- 보고 텍스트 (솔님 포맷) ----------
function report(){
  var s = scoped(), c = (DATA.campaigns||[]).filter(function(x){ return x.id===view.camp; })[0];
  var n = function(f){ return s.filter(f).length; };
  var st = function(name){ return n(function(l){ return l.status===name; }); };
  var rej = st('거절')+st('수신거부')+st('번호오류')+st('종료(부재 4회+)'), hope = st('2기 희망'), fin = st('상담 완료');
  var m1 = n(function(l){ return l.status==='부재중' && (l.miss||1)<=1; }), m2 = n(function(l){ return l.status==='부재중' && l.miss===2; }), m3 = n(function(l){ return l.status==='부재중' && l.miss>=3; });
  var nw = st('신규'), re = st('재연락')+st('무료특강 후 재연락'), od = st('원데이 구매·재연락');
  var items = {}; s.forEach(function(l){ (l.purchases||[]).forEach(function(p){ var k = /ARTIST/.test(p.item) ? 'AI 아티스트 1기' : p.item; items[k] = (items[k]||0)+1; }); });
  var d = new Date(), title = '잠재고객 보고 ('+(d.getMonth()+1)+'/'+d.getDate()+')'+(c && c.cpl ? ' 단가 '+c.cpl+'원' : '')+(c ? ' - '+c.name : '');
  var conv = n(function(l){ return (l.purchases||[]).length || l.status==='전환'; });
  var txt = title+'\n\n총 모집인원 : '+s.length+'명\n\n'
    + '1. 연락한 인원 : '+(rej+hope+fin)+'명\n거절 : '+rej+'명\n2기 희망 : '+hope+'명\n'+(fin?'상담 완료 : '+fin+'명\n':'')+'\n'
    + '1. 연락 할 인원 : '+(m1+m2+m3+nw+re+od)+'명\n부재중 1회 : '+m1+'명\n부재중 2회 : '+m2+'명\n부재중 3회 : '+m3+'명\n신규 연락 예정 : '+nw+'명\n재연락 진행중 : '+re+'명\n원데이 신청자 재연락 : '+od+'명\n\n'
    + Object.keys(items).map(function(k){ return k+' : '+items[k]+'명'; }).join('\n') + (Object.keys(items).length?'\n\n':'')
    + '전환 : '+conv+'명';
  var m = modal('<h3>보고 텍스트</h3><div class="hint">위 광고 탭에서 고른 범위로 세요 (지금: '+esc(c?c.name:'전체')+'). 숫자는 상태 칸 기준이에요.</div><textarea id="rT">'+esc(txt)+'</textarea>'
    + '<div class="btns"><button id="rX">닫기</button><button class="pri" id="rC">복사</button></div>');
  m.querySelector('#rX').onclick = function(){ m.remove(); };
  m.querySelector('#rC').onclick = function(){ navigator.clipboard.writeText(m.querySelector('#rT').value).then(function(){ toast('복사했어요'); }); };
}

// ---------- 편집 설정 (토큰) ----------
function editSetup(){
  if(TOKEN){
    var m0 = modal('<h3>편집 설정</h3><div class="hint">이 비밀번호로 편집이 열려 있어요. 토큰을 바꾸려면 새 토큰을 넣으세요.</div>'
      + '<label class="fld">새 GitHub 토큰<input type="password" id="tk" placeholder="github_pat_..."></label><div class="err" id="tkErr"></div>'
      + '<div class="btns"><button id="tX">닫기</button><button class="pri" id="tOk">바꾸기</button></div>');
    m0.querySelector('#tX').onclick = function(){ m0.remove(); };
    m0.querySelector('#tOk').onclick = function(){ setToken(m0); };
    return;
  }
  var url = 'https://github.com/settings/personal-access-tokens/new?name=consult&description=HS+consult+board&target_name=HyeonsuGAMSUNG&expires_in=365&contents=write';
  var m = modal('<h3>체크 켜기 (처음 한 번만)</h3>'
    + '<div class="hint">한 번만 하면 그다음부터는 <b>누구나 비밀번호만 치면 바로 체크</b>할 수 있어요.<br>'
    + '1) <a href="'+url+'" target="_blank" rel="noopener"><b>여기를 눌러 GitHub 열기</b></a> (HyeonsuGAMSUNG 계정 로그인. 이름·기간·권한은 채워져 있어요)<br>'
    + '2) Repository access에서 <b>Only select repositories</b> → <b>consult</b> 고르기<br>'
    + '3) 맨 아래 초록 버튼 <b>Generate token</b> 누르고, 나온 github_pat_... 복사<br>4) 아래에 붙여넣고 [체크 켜기]</div>'
    + '<label class="fld">GitHub 토큰<input type="password" id="tk" placeholder="github_pat_..." autocomplete="off"></label><div class="err" id="tkErr"></div>'
    + '<div class="btns"><button id="tX">취소</button><button class="pri" id="tOk">체크 켜기</button></div>');
  m.querySelector('#tX').onclick = function(){ m.remove(); };
  m.querySelector('#tOk').onclick = function(){ setToken(m); };
}
function setToken(m){
  var tok = m.querySelector('#tk').value.trim(), err = m.querySelector('#tkErr');
  if(!tok) { err.textContent = '토큰을 넣어 주세요'; return; }
  var old = TOKEN; TOKEN = tok;
  gh('').then(function(r){ if(!r.ok) throw new Error('토큰으로 저장소에 접근할 수 없어요 ('+r.status+')'); return r.json(); })
  .then(function(repo){ if(!repo.permissions || !repo.permissions.push) throw new Error('쓰기 권한(Contents: Read and write)이 없는 토큰이에요'); return enc(tok, PW); })
  .then(function(blob){ return ghGet(ADMIN_PATH).then(function(cur){ return ghPut(ADMIN_PATH, JSON.stringify(blob)+'\n', cur?cur.sha:null, 'consult: 편집 설정 ('+device()+')'); }); })
  .then(function(){ return loadData(); }).then(function(txt){ DATA = JSON.parse(txt); m.remove(); render(); toast('이제 체크할 수 있어요. 1분쯤 뒤부터는 다른 기기에서도 비밀번호만 치면 돼요.'); })
  .catch(function(e){ TOKEN = old; err.textContent = e.message||'실패했어요'; });
}

// ---------- 이벤트 ----------
function start(){
  $('#lock').hidden = true; $('#app').hidden = false;
  var fs = $('#fStatus'); fs.innerHTML = '<option value="">상태 전체</option>'+STATUSES.map(function(s){ return '<option>'+s+'</option>'; }).join('');
  render();
}
$('#tabs').addEventListener('click', function(e){ var b = e.target.closest('button'); if(b){ TAB = b.getAttribute('data-t'); closeLead(); render(); window.scrollTo(0,0); } });
$('#whoList').addEventListener('click', function(e){ var b = e.target.closest('button'); if(!b) return; if(b.hasAttribute('data-edit')) return editNames(); var n = b.getAttribute('data-n'); if(document.activeElement && document.activeElement!==b) document.activeElement.blur(); kept = {}; resF = ''; $('#work')._ids = null; try{ localStorage.setItem(LS_BY, by()===n ? '' : n); }catch(x){} $('#whoBar').classList.remove('need'); renderList(); });
$('#flts').addEventListener('click', function(e){ var b = e.target.closest('button'); if(b){ if(document.activeElement) document.activeElement.blur(); flt = b.getAttribute('data-v'); kept = {}; shown = {}; renderList(); } });
$('#wq').addEventListener('input', function(){ wq = this.value; renderList(); });
$('#work').addEventListener('click', function(e){
  var b = e.target.closest('button'), li = e.target.closest('li'); if(!b || !li) return; var id = li.getAttribute('data-id');
  if(b.hasAttribute('data-k')) check(id, b.getAttribute('data-k'));
  else if(b.hasAttribute('data-auto')){
    var a = rounds(findLead(DATA, id)), c = a[a.length-1], auto = !!b.getAttribute('data-auto'); if(!!c.auto===auto) return;
    setC(id, c.id, 'auto', auto);
    if(auto){ var d = nextWork(c.date<today() ? today() : c.date); setC(id, c.id, 'next', d); setC(id, c.id, 'nt', ''); setL(id, 'next', d); setL(id, 'nextAt', ''); }
    autosave(); renderList(id);
    if(!auto) li.querySelector('.when2 input').focus();
  }
  else if(b.hasAttribute('data-undo')) undo(id, b.getAttribute('data-undo'));
  else if(b.hasAttribute('data-more')){ more[id] = 1; renderList(id); }
  else if(b.hasAttribute('data-open')) openLead(id);
});
$('#work').addEventListener('input', function(e){ var el = e.target, f = el.getAttribute('data-f'); if(f==='note' || f==='sum'){ shown[el.getAttribute('data-c')] = 1; setC(el.closest('li').getAttribute('data-id'), el.getAttribute('data-c'), f, el.value); } });
$('#work').addEventListener('change', function(e){
  var el = e.target, f = el.getAttribute('data-f'), id = el.closest('li').getAttribute('data-id'), cid = el.getAttribute('data-c'); if(!f || f==='note' || f==='sum') return;
  var v = el.type==='checkbox' ? el.checked : el.value;
  if(f==='next' && !v) return;
  setC(id, cid, f, v);
  var a = rounds(findLead(DATA, id)), last = a.length && a[a.length-1].id===cid;
  if(last && f==='next') setL(id, 'next', v);
  if(last && f==='nt') setL(id, 'nextAt', v);
  if(last && f==='r') setL(id, 'status', RES[el.value]||'상담 완료');
  autosave(); renderList(f==='next'||f==='nt' ? '' : id);
});
$('#viewOnlyBtn').onclick = editSetup;
$('#camps').addEventListener('click', function(e){ var b = e.target.closest('button'); if(!b) return; view.camp = b.getAttribute('data-c'); render(); });
$('#stats').addEventListener('click', function(e){
  var b = e.target.closest('.stat'); if(!b) return; var k = b.getAttribute('data-b');
  if(k==='due'){ view.today = !view.today; $('#fToday').checked = view.today; view.statSel = ''; }
  else { view.statSel = (view.statSel===k ? '' : k); view.today = false; $('#fToday').checked = false; }
  render();
});
$('#q').addEventListener('input', function(){ view.q = this.value; render(); });
$('#fStatus').addEventListener('change', function(){ view.status = this.value; render(); });
$('#fOwner').addEventListener('change', function(){ view.owner = this.value; render(); });
$('#fToday').addEventListener('change', function(){ view.today = this.checked; render(); });
$('#tbl thead').addEventListener('click', function(e){ var th = e.target.closest('th[data-sort]'); if(!th) return; var f = th.getAttribute('data-sort'); view.dir = view.sort===f ? -view.dir : 1; view.sort = f; render(); });
$('#tbl tbody').addEventListener('click', function(e){ var tr = e.target.closest('tr[data-id]'); if(tr) openLead(tr.getAttribute('data-id')); });
$('#btnReport').onclick = report;
$('#btnAdd').onclick = addLead;
$('#work').addEventListener('click', function(e){ var b = e.target.closest('[data-info]'), w = e.target.closest('[data-full]'); if(w){ var x = w.getAttribute('data-full'); shown[x] = !shown[x]; return renderList(w.closest('li').getAttribute('data-id')); } if(!b) return; var id = b.closest('li').getAttribute('data-id'); shown[id] = !shown[id]; renderList(id); var n = $('#work li[data-id="'+id+'"] [data-info]'); if(n) n.focus({preventScroll:true}); });

$('#work').addEventListener('change', function(e){ if(!e.target.hasAttribute('data-own')) return; var id = e.target.closest('li').getAttribute('data-id'); kept[id] = 1; setL(id, 'owner', e.target.value); autosave(); renderList(id); });
$('#resBar').onclick = function(e){ var b = e.target.closest('[data-r]'); if(!b) return; if(document.activeElement) document.activeElement.blur(); kept = {}; resF = resF===b.dataset.r ? '' : b.dataset.r; renderList(); };
$('#btnEdit').onclick = editSetup; $('#btnEdit2').onclick = editSetup;
$('#btnSave').onclick = function(){ save(); };
$('#btnLock').onclick = function(){ if(OPS.length && !confirm('저장 안 한 변경이 있어요. 버리고 잠글까요?')) return; try{ localStorage.removeItem(LS_PW); }catch(e){} OPS = []; location.reload(); };
document.addEventListener('keydown', function(e){ if(e.key==='Escape') closeLead(); });
$('#tbl tbody').addEventListener('keydown', function(e){ if(e.key==='Enter' && e.target.matches('tr[data-id]')) openLead(e.target.getAttribute('data-id')); });

function tryPw(pw, remember){
  $('#pwErr').textContent = '여는 중…';
  return unlock(pw, remember).then(function(){ try{ start(); }catch(e){ console.error(e); toast('화면을 그리다 오류가 났어요: '+e.message); } }).catch(function(){ PW = null; TOKEN = null; $('#pwErr').textContent = '비밀번호가 맞지 않아요'; try{ localStorage.removeItem(LS_PW); }catch(e){} });
}
$('#pwGo').onclick = function(){ tryPw($('#pw').value, $('#pwRemember').checked); };
$('#pw').addEventListener('keydown', function(e){ if(e.key==='Enter') $('#pwGo').click(); });
if(!window.crypto || !crypto.subtle){ $('#pwErr').textContent = '이 브라우저에서는 열 수 없어요 (https 필요)'; }
else { var saved = null; try{ saved = localStorage.getItem(LS_PW); }catch(e){} if(saved) tryPw(saved, true); }
})();
