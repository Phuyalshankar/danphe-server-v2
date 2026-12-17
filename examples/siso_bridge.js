/**
 * siso_bridge.js — Zero-Endpoint Client SISO Adapter for Full Danphe School ERP UI
 *
 * Keeps 100% of Danphe School UI (Charts, Patro Calendar, 12 Sidebar Modules, Themes),
 * while routing EVERY /api/* call through Dolphin-Server v2's native Zero-JSON endpoints:
 *   - POST /auth/login, /auth/refresh, /auth/revoke
 *   - POST /siso (Universal Entity Engine on DualBusFabric)
 *   - POST /edge/webhook/pay (HMAC-SHA256 Payment Gateway)
 *   - POST /media/upload, GET /media/get/<sha>
 *   - GET  /rx/stream (Live SSE)
 */
(function(){
  'use strict';
  if (window.__danpheSisoBridgeInstalled) return;
  window.__danpheSisoBridgeInstalled = true;

  var origFetch = window.fetch.bind(window);
  var OrigES = window.EventSource;
  var pathParts = location.pathname.split('/').filter(Boolean);
  var TENANT = (pathParts[0] === 't' && pathParts[1]) ? pathParts[1].toLowerCase() : 'sch001';
  var BASE = (pathParts[0] === 't' && pathParts[1]) ? ('/t/' + TENANT) : '';
  var TOKEN = '';
  try { TOKEN = localStorage.getItem('danphe_auth_token') || ''; } catch(_){}
  var CUR_USER = null;
  var REFRESH_TIMER = null;
  var SEEDED_KEY = 'danphe_v2_seeded_' + TENANT;
  var WEBHOOK_DEV_SECRET = 'dev-local-dolphin-v2-secret-only';
  var SERVER_DEV_MODE = false;

  origFetch(BASE + '/health').then(function(r){ return r.text(); }).then(function(t){
    var p = parseServerSiso(t);
    SERVER_DEV_MODE = (p.kv && p.kv.dev === '1');
    if (!SERVER_DEV_MODE){
      WEBHOOK_DEV_SECRET = '';
      var dw = document.getElementById('demo-role-switcher');
      if (dw) dw.style.display = 'none';
    }
  }).catch(function(){});

  var COLS = {
    students: ['id','admission_no','full_name','gender','dob_bs','class_id','class_name','section_name','roll_no','guardian_name','guardian_phone','address','photo_url'],
    inquiries: ['id','student_name','target_class','guardian_name','guardian_phone','source','status'],
    teachers: ['id','username','full_name','role','phone','email','assigned_count'],
    users: ['id','username','full_name','role','phone','email','is_active'],
    classes: ['id','name','numeric_order'],
    sections: ['id','class_id','class_name','name'],
    subjects: ['id','class_id','class_name','code','name','th_full','pr_full','credit_hour'],
    sessions: ['id','name','bs_year','is_current'],
    syllabi: ['id','class_id','class_name','subject_id','subject_name','title','units_summary'],
    lessons: ['id','class_id','class_name','subject_id','subject_name','lesson_bs','topic','status'],
    assignments: ['id','class_id','class_name','subject_id','subject_name','title','description','due_bs','submission_count'],
    submissions: ['id','assignment_id','assignment_title','student_id','student_name','submission_text','status','marks_awarded'],
    books: ['id','isbn','title','author','total_copies','available_copies'],
    issues: ['id','book_id','title','user_id','borrower_name','issue_bs','status'],
    transport_routes: ['id','route_name','vehicle_no','monthly_fee'],
    transport_assign: ['id','student_id','student_name','route_id','route_name','stop_name','monthly_fee'],
    fee_structures: ['id','class_id','class_name','head_name','frequency','amount'],
    invoices: ['id','invoice_no','student_id','student_name','bs_month','total_amount','paid_amount','status'],
    payments: ['id','receipt_no','paid_bs','invoice_id','invoice_no','student_name','method','amount'],
    expenses: ['id','voucher_no','expense_bs','category','paid_to','amount','note'],
    payroll: ['id','user_id','full_name','bs_month','basic_salary','allowances','deductions','net_pay'],
    exams: ['id','name','term_no','start_bs','status'],
    exam_rules: ['id','exam_id','exam_name','class_id','class_name','subject_id','subject_code','subject_name','exam_bs','room_no','total_marks','pass_marks'],
    grading_scales: ['id','grade_letter','min_pct','max_pct','grade_point','remarks'],
    exam_marks: ['id','exam_id','student_id','subject_id','th_obtained','pr_obtained','final_grade','gpa'],
    attendance: ['id','student_id','status','date_bs'],
    hr_attendance: ['id','user_id','status','date_bs'],
    hr_leaves: ['id','user_id','full_name','leave_type','from_bs','to_bs','reason','status'],
    timetable: ['id','class_id','class_name','section_id','section_name','day_of_week','period_no','subject_id','subject_code','room_no'],
    teacher_assign: ['id','teacher_id','teacher_name','class_id','class_name','section_id','section_name','subject_id','subject_code','subject_name','is_class_teacher'],
    notices: ['id','title','body','date_bs','target_role'],
    notifications: ['id','category','priority','title','body','actor_name','deep_route','deep_tab','is_read','ack_at','created_bs'],
    messages: ['id','sender_id','sender_name','receiver_id','subject','message','attachment_url','sent_at'],
    events: ['id','title','event_type','start_bs','end_bs','description'],
    media_files: ['id','tail','entity_id','filename','mime_type','size_bytes','sha256','disk_uri'],
    audit_logs: ['id','action','entity_type','entity_id','username','detail','ts_bs'],
    inventory_items: ['id','code','name','unit','quantity','reorder_level','location'],
    fiscal_years: ['id','name','start_bs','end_bs','status','closed_at'],
    opening_balances: ['id','fiscal_year_id','account_type','category','debit','credit'],
    ledger_entries: ['id','entry_date_bs','account_type','category','debit','credit','ref_no','note'],
    tenants: ['id','code','name','address','active_students']
  };
  var NUM_FIELDS = {
    id:1, class_id:1, numeric_order:1, roll_no:1, assigned_count:1, is_active:1, th_full:1, pr_full:1, credit_hour:1,
    is_current:1, subject_id:1, assignment_id:1, student_id:1, submission_count:1, marks_awarded:1, total_copies:1,
    available_copies:1, book_id:1, user_id:1, monthly_fee:1, route_id:1, amount:1, total_amount:1, paid_amount:1,
    invoice_id:1, basic_salary:1, allowances:1, deductions:1, net_pay:1, exam_id:1, term_no:1, total_marks:1,
    pass_marks:1, min_pct:1, max_pct:1, th_obtained:1, pr_obtained:1, period_no:1, teacher_id:1, section_id:1,
    is_class_teacher:1, is_read:1, sender_id:1, receiver_id:1, entity_id:1, active_students:1, size_bytes:1,
    quantity:1, reorder_level:1, fiscal_year_id:1, debit:1, credit:1
  };

  var ROLES_MAP = {
    master: ['dashboard','academic:read','academic:write','students:read','students:write','teachers:read','teachers:write','hr:read','hr:write','hr:leave','hr:payroll','assignments:read','assignments:write','events:read','events:write','attendance:read','attendance:write','fees:read','fees:write','expenses:read','expenses:write','exams:read','exams:write','notices:read','notices:write','notifications:read','messages:read','messages:write','library:read','library:write','inventory:read','inventory:write','users:read','users:write','master:tenants'],
    admin: ['dashboard','academic:read','academic:write','students:read','students:write','teachers:read','teachers:write','hr:read','hr:write','hr:leave','hr:payroll','assignments:read','assignments:write','events:read','events:write','attendance:read','attendance:write','fees:read','fees:write','expenses:read','expenses:write','exams:read','exams:write','notices:read','notices:write','notifications:read','messages:read','messages:write','library:read','library:write','inventory:read','inventory:write','users:read','users:write'],
    teacher: ['dashboard','academic:read','students:read','teachers:read','hr:leave','assignments:read','assignments:write','events:read','events:write','attendance:read','attendance:write','exams:read','exams:write','notices:read','notifications:read','messages:read','messages:write','library:read','inventory:read'],
    accountant: ['dashboard','academic:read','students:read','teachers:read','hr:read','hr:leave','hr:payroll','events:read','fees:read','fees:write','expenses:read','expenses:write','inventory:read','inventory:write','notices:read','notifications:read','messages:read','messages:write'],
    librarian: ['dashboard','academic:read','students:read','teachers:read','hr:leave','events:read','library:read','library:write','notices:read','notifications:read','messages:read','messages:write'],
    parent: ['dashboard','academic:read','students:self','assignments:read','assignments:submit','events:read','attendance:self','fees:self','exams:self','notices:read','notifications:read','messages:read','messages:write','library:read'],
    student: ['dashboard','academic:read','students:self','assignments:read','assignments:submit','events:read','attendance:self','fees:self','exams:self','notices:read','notifications:read','messages:read','messages:write','library:read']
  };

  function escPipe(s){
    var str = String(s === undefined || s === null ? '' : s), out = '';
    for (var i = 0; i < str.length; i++){
      var c = str.charAt(i);
      out += c === '\\' ? '\\\\' : c === '|' ? '\\p' : c === '\n' ? '\\n' : c === '\r' ? '\\r' : c;
    }
    return out;
  }
  function splitPipe(line){
    var a = [], c = '';
    for (var i = 0; i < line.length; i++){
      var ch = line.charAt(i);
      if (ch === '\\' && i + 1 < line.length){
        var nx = line.charAt(++i);
        c += nx === 'p' ? '|' : nx === 'n' ? '\n' : nx === 'r' ? '\r' : nx === 't' ? '\t' : nx;
      } else if (ch === '|'){ a.push(c); c = ''; }
      else if (ch !== '\r'){ c += ch; }
    }
    a.push(c);
    return a;
  }
  function encodeSisoOut(obj){
    var lines = ['S|200|1|dolphin-v2-siso'];
    function emitArr(k, arr){
      lines.push('B|' + escPipe(k));
      if (!arr || !arr.length){ lines.push('C'); return; }
      var scalar = arr.every(function(x){ return x === null || typeof x !== 'object'; });
      if (scalar){
        lines.push('C|__val');
        lines.push('T|' + (typeof arr[0] === 'number' ? 'n' : typeof arr[0] === 'boolean' ? 'b' : 's'));
        for (var i = 0; i < arr.length; i++){
          var v = arr[i];
          lines.push('R|' + (v === null || v === undefined ? '' : escPipe(typeof v === 'boolean' ? (v ? '1' : '0') : v)));
        }
        return;
      }
      var cols = [], tps = [], seen = {};
      for (var r = 0; r < arr.length; r++){
        var rw = arr[r] || {};
        Object.keys(rw).forEach(function(rk){
          var rv = rw[rk];
          if (rv && typeof rv === 'object') return;
          if (!seen[rk]){ seen[rk] = 1; cols.push(rk); tps.push(typeof rv === 'number' ? 'n' : typeof rv === 'boolean' ? 'b' : 's'); }
        });
      }
      lines.push('C|' + cols.map(escPipe).join('|'));
      lines.push('T|' + tps.join('|'));
      for (var ri = 0; ri < arr.length; ri++){
        var row = arr[ri] || {};
        lines.push('R|' + cols.map(function(c){
          var v = row[c];
          return v === null || v === undefined ? '' : escPipe(typeof v === 'boolean' ? (v ? '1' : '0') : v);
        }).join('|'));
      }
    }
    function walk(pfx, val){
      if (val === undefined) return;
      if (val === null){ lines.push('Z|' + escPipe(pfx) + '|'); return; }
      if (Array.isArray(val)){ emitArr(pfx || 'rows', val); return; }
      if (typeof val === 'boolean'){ lines.push('L|' + escPipe(pfx) + '|' + (val ? '1' : '0')); return; }
      if (typeof val === 'number'){ lines.push('N|' + escPipe(pfx) + '|' + String(val)); return; }
      if (typeof val !== 'object'){ lines.push('K|' + escPipe(pfx) + '|' + escPipe(val)); return; }
      lines.push('O|' + escPipe(pfx) + '|');
      Object.keys(val).forEach(function(k){ walk(pfx ? (pfx + '.' + k) : k, val[k]); });
    }
    if (obj && typeof obj === 'object') Object.keys(obj).forEach(function(k){ walk(k, obj[k]); });
    return lines.join('\n') + '\n';
  }
  function sisoResp(status, obj){
    var body = encodeSisoOut(obj || {});
    if (status >= 400) body = body.replace(/^S\|200\|1/, 'S|' + status + '|0');
    return new Response(body, { status: status, headers: { 'Content-Type': 'text/x-siso; charset=utf-8' } });
  }
  function decodeWireInput(raw){
    if (!raw || typeof raw !== 'string') return {};
    var s = raw.replace(/^\s+/, '');
    if (s.charAt(0) === '{'){
      try { return window.JSON.parse(s); } catch(_){ return {}; }
    }
    var out = {}, ls = raw.split('\n'), curA = null, cols = [], tps = [], sc = false;
    function setNested(o, p, v){
      var ks = String(p).split('.'), c = o;
      for (var i = 0; i < ks.length - 1; i++){ if (!ks[i]) continue; if (!c[ks[i]] || typeof c[ks[i]] !== 'object') c[ks[i]] = {}; c = c[ks[i]]; }
      c[ks[ks.length - 1]] = v;
    }
    for (var i = 0; i < ls.length; i++){
      if (!ls[i]) continue;
      var f = splitPipe(ls[i]), tg = f[0];
      if (tg === 'K' && f.length >= 3) setNested(out, f[1], f[2]);
      else if (tg === 'N' && f.length >= 3) setNested(out, f[1], f[2] === '' ? 0 : Number(f[2]));
      else if (tg === 'L' && f.length >= 3) setNested(out, f[1], f[2] === '1');
      else if (tg === 'B' && f.length >= 2){ curA = []; cols = []; tps = []; sc = false; setNested(out, f[1], curA); }
      else if (tg === 'C'){ cols = f.slice(1); sc = cols.length === 1 && cols[0] === '__val'; }
      else if (tg === 'T'){ tps = f.slice(1); }
      else if (tg === 'R' && curA){
        if (sc){ var rv = f[1] !== undefined ? f[1] : ''; curA.push(tps[0] === 'n' ? Number(rv) : rv); }
        else { var rw = {}; for (var ci = 0; ci < cols.length; ci++){ var cn = cols[ci]; if (!cn) continue; var v = f[ci + 1] !== undefined ? f[ci + 1] : ''; rw[cn] = tps[ci] === 'n' ? Number(v || 0) : tps[ci] === 'b' ? (v === '1') : v; } curA.push(rw); }
      }
    }
    return out;
  }

  function parseServerSiso(txt){
    var kv = {}, cols = [], rows = [], ok = false, httpStatus = 200;
    var lines = String(txt || '').split('\n');
    for (var i = 0; i < lines.length; i++){
      if (!lines[i]) continue;
      var p = splitPipe(lines[i]);
      if (p[0] === 'S'){ httpStatus = Number(p[1] || 200); ok = (p[2] === '1'); }
      else if (p[0] === 'K' || p[0] === 'N' || p[0] === 'L'){ kv[p[1]] = p[2]; }
      else if (p[0] === 'C'){ cols = p.slice(1); }
      else if (p[0] === 'R'){
        var obj = {};
        for (var k = 0; k < cols.length; k++){
          var key = cols[k], raw = p[k + 1] || '';
          obj[key] = NUM_FIELDS[key] ? Number(raw || 0) : raw;
        }
        rows.push(obj);
      }
    }
    return { ok: ok, httpStatus: httpStatus, kv: kv, rows: rows };
  }

  async function sisoRpc(linesStr){
    var hdrs = { 'Content-Type': 'text/x-siso' };
    if (TOKEN) hdrs['Authorization'] = 'Bearer ' + TOKEN;
    var r = await origFetch(BASE + '/siso', { method: 'POST', headers: hdrs, body: linesStr });
    var txt = await r.text();
    if (r.status === 401 && TOKEN){
      var rf = await tryRefresh();
      if (rf){
        hdrs['Authorization'] = 'Bearer ' + TOKEN;
        r = await origFetch(BASE + '/siso', { method: 'POST', headers: hdrs, body: linesStr });
        txt = await r.text();
      }
    }
    return { status: r.status, parsed: parseServerSiso(txt), raw: txt };
  }
  async function tryRefresh(){
    if (!TOKEN) return false;
    var r = await origFetch(BASE + '/auth/refresh', { method: 'POST', headers: { 'Content-Type': 'text/x-siso' }, body: 'K|token|' + TOKEN + '\n' });
    if (r.status !== 200) return false;
    var p = parseServerSiso(await r.text());
    if (p.kv && p.kv.token){
      TOKEN = p.kv.token;
      window.danpheAuthToken = TOKEN;
      try { localStorage.setItem('danphe_auth_token', TOKEN); } catch(_){}
      return true;
    }
    return false;
  }
  function scheduleRefresh(){
    if (REFRESH_TIMER) clearInterval(REFRESH_TIMER);
    REFRESH_TIMER = setInterval(function(){ void tryRefresh(); }, 40000);
  }
  function buildFieldLines(prefix, obj, cols){
    var out = '';
    var keys = cols || Object.keys(obj || {});
    for (var i = 0; i < keys.length; i++){
      var k = keys[i], v = obj[k];
      if (v === undefined || v === null) continue;
      if (NUM_FIELDS[k] || typeof v === 'number'){
        out += 'N|' + prefix + escPipe(k) + '|' + String(Math.round(Number(v) || 0)) + '\n';
      } else {
        out += 'K|' + prefix + escPipe(k) + '|' + escPipe(v) + '\n';
      }
    }
    return out;
  }
  async function dbFind(entity){
    var cols = COLS[entity] || ['id'];
    var r = await sisoRpc('K|entity|' + entity + '\nK|op|FIND\nN|limit|250\nK|cols|' + cols.join(',') + '\n');
    return r.parsed.rows || [];
  }
  async function dbPut(entity, obj){
    var rec = Object.assign({}, obj || {});
    if (!rec.id){
      var cur = await dbFind(entity);
      var maxId = 0;
      for (var i = 0; i < cur.length; i++) maxId = Math.max(maxId, Number(cur[i].id || 0));
      rec.id = maxId + 1;
    }
    var r = await sisoRpc('K|entity|' + entity + '\nK|op|PUT\n' + buildFieldLines('f_', rec));
    return { ok: r.status === 200, id: rec.id, record: rec };
  }
  async function dbPatch(entity, idVal, patch){
    var r = await sisoRpc('K|entity|' + entity + '\nK|op|PATCH\nN|w_id|' + Number(idVal) + '\n' + buildFieldLines('f_', patch));
    return r.status === 200;
  }
  async function dbDel(entity, idVal){
    var r = await sisoRpc('K|entity|' + entity + '\nK|op|DEL\nN|w_id|' + Number(idVal) + '\n');
    return r.status === 200;
  }

  async function hmacSha256Hex(secretStr, msgStr){
    var enc = new TextEncoder();
    var key = await crypto.subtle.importKey('raw', enc.encode(secretStr), { name:'HMAC', hash:'SHA-256' }, false, ['sign']);
    var sig = await crypto.subtle.sign('HMAC', key, enc.encode(msgStr));
    var b = new Uint8Array(sig), hex = '';
    for (var i = 0; i < b.length; i++) hex += b[i].toString(16).padStart(2, '0');
    return hex;
  }
  async function logAudit(action, entityType, entityId, detail){
    try {
      await dbPut('audit_logs', {
        action: action, entity_type: entityType, entity_id: Number(entityId || 0),
        username: (CUR_USER && CUR_USER.username) || 'system',
        detail: detail, ts_bs: '2083-09-01'
      });
    } catch(_){}
  }

  async function postDoubleEntry(dateBs, drType, drCat, crType, crCat, amt, refNo, note){
    var nAmt = Math.max(0, Math.round(Number(amt) || 0));
    if (!nAmt) return;
    await dbPut('ledger_entries', { entry_date_bs: dateBs, account_type: drType, category: drCat, debit: nAmt, credit: 0, ref_no: refNo, note: note });
    await dbPut('ledger_entries', { entry_date_bs: dateBs, account_type: crType, category: crCat, debit: 0, credit: nAmt, ref_no: refNo, note: note });
  }

  async function sendPaymentGateway(ref, amt){
    if (!SERVER_DEV_MODE || !WEBHOOK_DEV_SECRET) return null;
    var idem32 = Math.floor(Date.now() / 1000) & 0x7FFFFFFF;
    var payload = 'K|tenant|' + TENANT + '\nK|ref|' + escPipe(ref) + '\nN|amount|' + Math.round(Number(amt) || 0) + '\nK|idem|' + idem32 + '\n';
    var sig = await hmacSha256Hex(WEBHOOK_DEV_SECRET, payload);
    return origFetch(BASE + '/edge/webhook/pay', {
      method: 'POST',
      headers: { 'Content-Type': 'text/x-siso', 'X-Dolphin-Sig': sig },
      body: payload
    });
  }

  var SEEDING_PROMISE = null;
  async function seedSchoolIfNeeded(){
    if (SEEDING_PROMISE) return SEEDING_PROMISE;
    SEEDING_PROMISE = (async function(){
      var existing = await dbFind('students');
      if (existing.length > 0){ try { localStorage.setItem(SEEDED_KEY, '1'); } catch(_){} return; }
      var cRows = [
        { id:1, name:'Grade 8', numeric_order:8 },
        { id:2, name:'Grade 9', numeric_order:9 },
        { id:3, name:'Grade 10', numeric_order:10 }
      ];
      for (var i = 0; i < cRows.length; i++) await dbPut('classes', cRows[i]);
      var secRows = [
        { id:1, class_id:1, class_name:'Grade 8', name:'A' },
        { id:2, class_id:2, class_name:'Grade 9', name:'A' },
        { id:3, class_id:3, class_name:'Grade 10', name:'A' }
      ];
      for (i = 0; i < secRows.length; i++) await dbPut('sections', secRows[i]);
      var subRows = [
        { id:1, class_id:3, class_name:'Grade 10', code:'ENG-10', name:'Compulsory English', th_full:75, pr_full:25, credit_hour:4 },
        { id:2, class_id:3, class_name:'Grade 10', code:'MTH-10', name:'Mathematics', th_full:75, pr_full:25, credit_hour:5 },
        { id:3, class_id:3, class_name:'Grade 10', code:'SCI-10', name:'Science & Tech', th_full:75, pr_full:25, credit_hour:4 }
      ];
      for (i = 0; i < subRows.length; i++) await dbPut('subjects', subRows[i]);
      await dbPut('sessions', { id:1, name:'BS 2083 Active Session', bs_year:'2083', is_current:1 });
      var stuSeed = [
        ['ADM-2083-01','Aarav Karki','M','2068-02-12',3,'Grade 10','A',1,'Hari Karki','9841000001'],
        ['ADM-2083-02','Nisha Magar','F','2068-05-19',3,'Grade 10','A',2,'Kiran Magar','9841000002'],
        ['ADM-2083-03','Sita Rai','F','2069-01-08',2,'Grade 9','A',1,'Pemba Rai','9841000003'],
        ['ADM-2083-04','Bikash Thapa','M','2069-07-22',2,'Grade 9','A',2,'Ram Thapa','9841000004'],
        ['ADM-2083-05','Prakash Gurung','M','2070-03-14',1,'Grade 8','A',1,'Suman Gurung','9841000005'],
        ['ADM-2083-06','Anjali Shrestha','F','2070-09-04',1,'Grade 8','A',2,'Mina Shrestha','9841000006']
      ];
      for (i = 0; i < stuSeed.length; i++){
        var s = stuSeed[i];
        await dbPut('students', { id:i+1, admission_no:s[0], full_name:s[1], gender:s[2], dob_bs:s[3], class_id:s[4], class_name:s[5], section_name:s[6], roll_no:s[7], guardian_name:s[8], guardian_phone:s[9], address:'Kathmandu', photo_url:'' });
        await dbPut('attendance', { id:i+1, student_id:i+1, status:(i < 5 ? 'present' : 'absent'), date_bs:'2083-09-01' });
      }
      await dbPut('teachers', { id:1, username:'teacher1', full_name:'Ramesh Adhikari', role:'teacher', phone:'9841555111', email:'ramesh@danphe.edu.np', assigned_count:3 });
      await dbPut('users', { id:1, username:'master', full_name:'System Master', role:'master', phone:'9851000000', email:'master@danphe.edu.np', is_active:1 });
      await dbPut('users', { id:2, username:'admin', full_name:'Principal Admin', role:'admin', phone:'9851000001', email:'principal@danphe.edu.np', is_active:1 });
      await dbPut('users', { id:3, username:'teacher1', full_name:'Ramesh Adhikari', role:'teacher', phone:'9841555111', email:'ramesh@danphe.edu.np', is_active:1 });
      await dbPut('users', { id:4, username:'accountant1', full_name:'Sita Poudel', role:'accountant', phone:'9841555222', email:'accounts@danphe.edu.np', is_active:1 });
      await dbPut('users', { id:5, username:'librarian1', full_name:'Nabin Basnet', role:'librarian', phone:'9841555333', email:'library@danphe.edu.np', is_active:1 });
      await dbPut('users', { id:6, username:'parent1', full_name:'Hari Karki', role:'parent', phone:'9841000001', email:'hari@danphe.edu.np', is_active:1 });
      await dbPut('users', { id:7, username:'student1', full_name:'Aarav Karki', role:'student', phone:'9841000001', email:'aarav@danphe.edu.np', is_active:1 });
      await dbPut('books', { id:1, isbn:'978-9937-01', title:'NEB Physics Class 10', author:'Dr. B. Paudel', total_copies:20, available_copies:17 });
      await dbPut('books', { id:2, isbn:'978-9937-02', title:'Optional Mathematics BS', author:'H. Shrestha', total_copies:15, available_copies:12 });
      await dbPut('transport_routes', { id:1, route_name:'Kalanki - Baneshwor Route A', vehicle_no:'Ba 2 Kha 4109', monthly_fee:1800 });
      await dbPut('fee_structures', { id:1, class_id:3, class_name:'Grade 10', head_name:'Monthly Tuition Fee', frequency:'monthly', amount:4500 });
      await dbPut('invoices', { id:1, invoice_no:'INV-2083-101', student_id:1, student_name:'Aarav Karki', bs_month:'2083-Mangsir', total_amount:6000, paid_amount:6000, status:'paid' });
      await dbPut('invoices', { id:2, invoice_no:'INV-2083-102', student_id:2, student_name:'Nisha Magar', bs_month:'2083-Mangsir', total_amount:6000, paid_amount:2500, status:'partial' });
      await dbPut('invoices', { id:3, invoice_no:'INV-2083-103', student_id:3, student_name:'Sita Rai', bs_month:'2083-Mangsir', total_amount:5500, paid_amount:0, status:'unpaid' });
      await dbPut('payments', { id:1, receipt_no:'RCP-2083-901', paid_bs:'2083-09-01', invoice_id:1, invoice_no:'INV-2083-101', student_name:'Aarav Karki', method:'esewa', amount:6000 });
      await dbPut('payments', { id:2, receipt_no:'RCP-2083-902', paid_bs:'2083-09-01', invoice_id:2, invoice_no:'INV-2083-102', student_name:'Nisha Magar', method:'cash', amount:2500 });
      await dbPut('expenses', { id:1, voucher_no:'EXP-2083-01', expense_bs:'2083-09-01', category:'utilities', paid_to:'Nepal Electricity Authority', amount:14500, note:'Campus Power Bill' });
      await dbPut('exams', { id:1, name:'First Terminal Examination 2083', term_no:1, start_bs:'2083-09-10', status:'published' });
      await dbPut('grading_scales', { id:1, grade_letter:'A+', min_pct:90, max_pct:100, grade_point:'4.0', remarks:'Outstanding' });
      await dbPut('grading_scales', { id:2, grade_letter:'A', min_pct:80, max_pct:89, grade_point:'3.6', remarks:'Excellent' });
      await dbPut('events', { id:1, title:'Winter Sports Meet', event_type:'sports', start_bs:'2083-09-08', end_bs:'2083-09-10', description:'Inter-house athletics at campus ground' });
      await dbPut('notices', { id:1, title:'First Term Exam Schedule Published', body:'Exam starts Mangsir 10 BS.', date_bs:'2083-09-01', target_role:'all' });
      await dbPut('notifications', { id:1, category:'system', priority:'urgent', title:'Zero-Endpoint SISO Bus Live', body:'All 12 ERP modules running cleanly over DualBusFabric.', actor_name:'Principal Admin', deep_route:'dashboard', deep_tab:'overview', is_read:0, ack_at:'', created_bs:'2083-09-01' });
      await dbPut('notifications', { id:2, category:'fees', priority:'normal', title:'Fee Receipt Verified via eSewa', body:'INV-2083-101 paid Rs 6000 over SISO Payment Gateway.', actor_name:'Accountant', deep_route:'ops', deep_tab:'invoices', is_read:0, ack_at:'', created_bs:'2083-09-01' });
      await dbPut('inquiries', { id:1, student_name:'Suman Adhikari', target_class:'Grade 9', guardian_name:'Bishnu Adhikari', guardian_phone:'9841888999', source:'walk-in', status:'open' });
      await dbPut('teacher_assign', { id:1, teacher_id:1, teacher_name:'Ramesh Adhikari', class_id:3, class_name:'Grade 10', section_id:3, section_name:'A', subject_id:2, subject_code:'MTH-10', subject_name:'Mathematics', is_class_teacher:1 });
      await dbPut('teacher_assign', { id:2, teacher_id:1, teacher_name:'Ramesh Adhikari', class_id:3, class_name:'Grade 10', section_id:3, section_name:'A', subject_id:3, subject_code:'SCI-10', subject_name:'Science & Tech', is_class_teacher:0 });
      await dbPut('syllabi', { id:1, class_id:3, class_name:'Grade 10', subject_id:2, subject_name:'Mathematics', title:'Algebra & Trigonometry', units_summary:'Quadratic Eq, Arithmetic Series, Trigonometric Identities' });
      await dbPut('lessons', { id:1, class_id:3, class_name:'Grade 10', subject_id:2, subject_name:'Mathematics', lesson_bs:'2083-09-01', topic:'Quadratic Formula Derivation', status:'completed' });
      await dbPut('lessons', { id:2, class_id:3, class_name:'Grade 10', subject_id:3, subject_name:'Science & Tech', lesson_bs:'2083-09-02', topic:'Newtons Laws & Momentum', status:'in_progress' });
      await dbPut('timetable', { id:1, class_id:3, class_name:'Grade 10', section_id:3, section_name:'A', day_of_week:'SUN', period_no:1, subject_id:1, subject_code:'ENG-10', room_no:'R-101' });
      await dbPut('timetable', { id:2, class_id:3, class_name:'Grade 10', section_id:3, section_name:'A', day_of_week:'MON', period_no:1, subject_id:2, subject_code:'MTH-10', room_no:'R-101' });
      await dbPut('timetable', { id:3, class_id:3, class_name:'Grade 10', section_id:3, section_name:'A', day_of_week:'TUE', period_no:2, subject_id:3, subject_code:'SCI-10', room_no:'Lab-1' });
      await dbPut('assignments', { id:1, class_id:3, class_name:'Grade 10', subject_id:2, subject_name:'Mathematics', title:'Quadratic Equations Ex 4.2', description:'Solve problems 1 to 10 in notebook.', due_bs:'2083-09-05', submission_count:1 });
      await dbPut('submissions', { id:1, assignment_id:1, assignment_title:'Quadratic Equations Ex 4.2', student_id:1, student_name:'Aarav Karki', submission_text:'Submitted all 10 worked problems.', status:'submitted', marks_awarded:18 });
      await dbPut('hr_attendance', { id:1, user_id:1, status:'present', date_bs:'2083-09-01' });
      await dbPut('hr_leaves', { id:1, user_id:3, full_name:'Ramesh Adhikari', leave_type:'casual', from_bs:'2083-09-10', to_bs:'2083-09-11', reason:'Family ceremony', status:'pending' });
      await dbPut('payroll', { id:1, user_id:1, full_name:'Ramesh Adhikari', bs_month:'2083-Mangsir', basic_salary:38000, allowances:3000, deductions:1000, net_pay:40000 });
      await dbPut('issues', { id:1, book_id:1, title:'NEB Physics Class 10', user_id:7, borrower_name:'Aarav Karki', issue_bs:'2083-08-25', status:'issued' });
      await dbPut('transport_assign', { id:1, student_id:1, student_name:'Aarav Karki', route_id:1, route_name:'Kalanki - Baneshwor Route A', stop_name:'Kalanki Chowk', monthly_fee:1800 });
      await dbPut('exam_rules', { id:1, exam_id:1, exam_name:'First Terminal Examination 2083', class_id:3, class_name:'Grade 10', subject_id:2, subject_code:'MTH-10', subject_name:'Mathematics', exam_bs:'2083-09-10', room_no:'Hall-A', total_marks:100, pass_marks:35 });
      await dbPut('grading_scales', { id:3, grade_letter:'B+', min_pct:70, max_pct:79, grade_point:'3.2', remarks:'Very Good' });
      await dbPut('grading_scales', { id:4, grade_letter:'B', min_pct:60, max_pct:69, grade_point:'2.8', remarks:'Good' });
      await dbPut('grading_scales', { id:5, grade_letter:'C+', min_pct:50, max_pct:59, grade_point:'2.4', remarks:'Satisfactory' });
      await dbPut('exam_marks', { id:1, exam_id:1, student_id:1, subject_id:2, th_obtained:70, pr_obtained:24, final_grade:'A+', gpa:'4.0' });
      await dbPut('exam_marks', { id:2, exam_id:1, student_id:2, subject_id:2, th_obtained:64, pr_obtained:22, final_grade:'A', gpa:'3.6' });
      await dbPut('messages', { id:1, sender_id:101, sender_name:'Principal Admin', receiver_id:3, subject:'Exam Prep Review', message:'Please upload First Term Grade 10 math question set before Friday.', attachment_url:'', sent_at:'2083-09-01' });
      await dbPut('media_files', { id:1, tail:'general', entity_id:1, filename:'academic_calendar_2083.pdf', mime_type:'application/pdf', size_bytes:24576, sha256:'demo2083', disk_uri:'/media/get/demo2083' });
      await dbPut('audit_logs', { id:1, action:'SISO_BOOT', entity_type:'school', entity_id:1, username:'admin', detail:'Initialized Zero-Endpoint SISO1 DualBus Schema', ts_bs:'2083-09-01' });
      await dbPut('inventory_items', { id:1, code:'INV-2083-01', name:'A4 Paper Reams (80gsm)', unit:'box', quantity:35, reorder_level:10, location:'Store-A' });
      await dbPut('inventory_items', { id:2, code:'LOW-2083-02', name:'Whiteboard Markers Set', unit:'pcs', quantity:2, reorder_level:10, location:'Store-B' });
      await dbPut('inventory_items', { id:3, code:'INV-2083-03', name:'Exam Answer Booklets', unit:'bundle', quantity:120, reorder_level:25, location:'Exam Cell' });
      await dbPut('fiscal_years', { id:1, name:'FY 2083/84 BS', start_bs:'2083-04-01', end_bs:'2084-03-31', status:'open', closed_at:'-' });
      await dbPut('opening_balances', { id:1, fiscal_year_id:1, account_type:'asset', category:'cash_in_hand_bank', debit:50000, credit:0 });
      await dbPut('opening_balances', { id:2, fiscal_year_id:1, account_type:'liability', category:'opening_campus_capital', debit:0, credit:50000 });
      await postDoubleEntry('2083-04-01', 'asset', 'cash_in_hand_bank', 'liability', 'opening_campus_capital', 50000, 'OP-2083', 'Opening Campus Fund');
      await postDoubleEntry('2083-09-01', 'asset', 'cash_in_hand_bank', 'income', 'student_fee_esewa', 6000, 'RCP-2083-901', 'INV-2083-101 Aarav Karki');
      await postDoubleEntry('2083-09-01', 'asset', 'cash_in_hand_bank', 'income', 'student_fee_cash', 2500, 'RCP-2083-902', 'INV-2083-102 Nisha Magar');
      await postDoubleEntry('2083-09-01', 'expense', 'utilities', 'asset', 'cash_in_hand_bank', 14500, 'EXP-2083-01', 'Campus Power Bill');
    })();
    try { await SEEDING_PROMISE; } finally { SEEDING_PROMISE = null; }
  }

  function makeUserObj(uname, roleName){
    var role = String(roleName || 'admin').toLowerCase();
    var names = { admin:'Principal Admin', master:'System Master', teacher:'Ramesh Adhikari', accountant:'Sita Poudel', librarian:'Nabin Basnet', student:'Aarav Karki', parent:'Hari Karki' };
    return {
      id: role === 'admin' ? 101 : 102,
      schoolId: 1,
      schoolCode: TENANT.toUpperCase(),
      schoolName: 'Danphe Model Secondary School',
      role: role,
      username: uname,
      fullName: names[role] || uname,
      modules: ROLES_MAP[role] || ['dashboard']
    };
  }
  function roleFromUsername(u){
    var lu = String(u || '').toLowerCase();
    if (lu === 'principal' || lu === 'admin') return 'admin';
    if (lu === 'master') return 'master';
    if (lu.indexOf('teach') === 0) return 'teacher';
    if (lu.indexOf('acc') === 0) return 'accountant';
    if (lu.indexOf('lib') === 0) return 'librarian';
    if (lu.indexOf('par') === 0) return 'parent';
    if (lu.indexOf('stu') === 0) return 'student';
    return 'admin';
  }

  async function routeApiRequest(rawUrl, init){
    var u = new URL(rawUrl, location.origin);
    var p = u.pathname;
    if (p.indexOf('/t/') === 0){
      var sl = p.indexOf('/', 3);
      p = sl >= 0 ? p.slice(sl) : '/';
    }
    var m = String((init && init.method) || 'GET').toUpperCase();
    var bodyObj = decodeWireInput(init && init.body ? String(init.body) : '');

    if (p === '/api/login' && m === 'POST'){
      var uname = bodyObj.username || bodyObj.user || 'admin';
      var pwd = bodyObj.password || bodyObj.pass || '';
      var lr = await origFetch(BASE + '/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'text/x-siso' },
        body: 'K|tenant|' + TENANT + '\nK|user|' + escPipe(uname) + '\nK|pass|' + escPipe(pwd) + '\n'
      });
      var lp = parseServerSiso(await lr.text());
      if (lr.status !== 200 || !lp.kv.token){
        return sisoResp(401, { error: 'Invalid credentials for SISO user ' + uname });
      }
      TOKEN = lp.kv.token;
      window.danpheAuthToken = TOKEN;
      try { localStorage.setItem('danphe_auth_token', TOKEN); } catch(_){}
      var rl = roleFromUsername(uname);
      CUR_USER = makeUserObj(uname, rl);
      try { localStorage.setItem('danphe_v2_user', uname + '|' + rl); } catch(_){}
      scheduleRefresh();
      if (rl === 'admin' || rl === 'master' || rl === 'teacher' || rl === 'accountant' || rl === 'librarian') await seedSchoolIfNeeded();
      return sisoResp(200, { token: TOKEN, user: CUR_USER, status: 1 });
    }

    if (p === '/api/account/profile'){
      var cu = CUR_USER || makeUserObj('admin', 'admin');
      return sisoResp(200, { user: { id: cu.id, username: cu.username, full_name: cu.fullName, role: cu.role, school_name: cu.schoolName } });
    }

    if (p === '/api/me'){
      if (!TOKEN) return sisoResp(401, { error: 'Unauthorized' });
      var okRef = await tryRefresh();
      if (!okRef) return sisoResp(401, { error: 'Session expired' });
      if (!CUR_USER){
        var saved = '';
        try { saved = localStorage.getItem('danphe_v2_user') || 'admin|admin'; } catch(_){ saved = 'admin|admin'; }
        var sp = saved.split('|');
        CUR_USER = makeUserObj(sp[0], sp[1]);
      }
      scheduleRefresh();
      return sisoResp(200, { user: CUR_USER });
    }

    if (p === '/api/dashboard'){
      var [stus, att, invs, pays, bks, rts, evs, nts] = await Promise.all([
        dbFind('students'), dbFind('attendance'), dbFind('invoices'), dbFind('payments'),
        dbFind('books'), dbFind('transport_routes'), dbFind('events'), dbFind('notices')
      ]);
      var boys = 0, girls = 0, other = 0, clsMap = {};
      for (var i = 0; i < stus.length; i++){
        var g = String(stus[i].gender || 'M').toUpperCase();
        if (g === 'F') girls++; else if (g === 'M') boys++; else other++;
        var cn = stus[i].class_name || 'Grade 10';
        clsMap[cn] = (clsMap[cn] || 0) + 1;
      }
      var pres = 0;
      for (i = 0; i < att.length; i++) if (att[i].status === 'present') pres++;
      var billed = 0, collected = 0;
      for (i = 0; i < invs.length; i++){ billed += Number(invs[i].total_amount || 0); collected += Number(invs[i].paid_amount || 0); }
      var todayFee = 0;
      for (i = 0; i < pays.length; i++) todayFee += Number(pays[i].amount || 0);
      var totB = 0, avB = 0;
      for (i = 0; i < bks.length; i++){ totB += Number(bks[i].total_copies || 0); avB += Number(bks[i].available_copies || 0); }
      var myStus = (CUR_USER && (CUR_USER.role === 'student' || CUR_USER.role === 'parent') && stus.length)
        ? [{ full_name: stus[0].full_name, admission_no: stus[0].admission_no, class_name: stus[0].class_name, section_name: stus[0].section_name, present_days: 1, avg_gpa: '3.85', due_rs: 0 }]
        : [];
      return sisoResp(200, {
        bsToday: '2083-09-01 BS',
        myStudents: myStus,
        totalStudents: stus.length,
        todayPresent: pres,
        todayFeeRs: todayFee,
        pendingDueRs: Math.max(0, billed - collected),
        noticeCount: nts.length,
        latestNotice: (nts[0] && nts[0].title) || 'SISO1 Dual-Bus Active',
        genderCounts: { boys: boys, girls: girls, other: other },
        attendanceSummary: { present: pres, absent: Math.max(0, stus.length - pres), ratePct: stus.length ? Math.round((pres / stus.length) * 100) : 0 },
        feeSummary: { billedTotal: billed, collectedTotal: collected },
        libraryStats: { totalCopies: totB, availableCopies: avB, busRoutes: rts.length },
        classStats: Object.keys(clsMap).map(function(k){ return { className: k, count: clsMap[k] }; }),
        recentPayments: pays.slice(-5).reverse(),
        recentEvents: evs,
        recentNotices: nts
      });
    }

    if (p === '/api/events'){ return sisoResp(200, { rows: await dbFind('events') }); }
    if (p === '/api/notices' && m === 'GET'){ return sisoResp(200, { rows: await dbFind('notices') }); }
    if (p === '/api/notices' && m === 'POST'){ await dbPut('notices', { title: bodyObj.title, body: bodyObj.body, date_bs: '2083-09-01', target_role: bodyObj.targetRole || 'all' }); return sisoResp(200, { message: 'Notice published over SISO' }); }
    if (p.indexOf('/api/notices/') === 0 && m === 'DELETE'){ await dbDel('notices', Number(p.split('/')[3] || 0)); return sisoResp(200, { message: 'Notice deleted' }); }
    if (p === '/api/notifications'){
      var ntf = await dbFind('notifications');
      return sisoResp(200, { rows: ntf, unreadCount: ntf.filter(function(n){ return !Number(n.is_read || 0); }).length, chatUnreadCount: 0 });
    }
    if (p === '/api/notifications/ack'){
      if (bodyObj.markAll){
        var allN = await dbFind('notifications');
        for (var ni = 0; ni < allN.length; ni++) await dbPatch('notifications', allN[ni].id, { is_read: 1, ack_at: '2083-09-01' });
      } else if (bodyObj.notifId){
        await dbPatch('notifications', Number(bodyObj.notifId), { is_read: 1, ack_at: '2083-09-01' });
      }
      return sisoResp(200, { message: 'Acknowledged' });
    }

    if (p === '/api/students' && m === 'GET'){ return sisoResp(200, { rows: await dbFind('students') }); }
    if (p === '/api/students' && m === 'POST'){
      await dbPut('students', { admission_no: bodyObj.admissionNo, full_name: bodyObj.fullName, gender: bodyObj.gender || 'M', dob_bs: bodyObj.dobBs || '2070-01-01', class_id: 3, class_name: 'Grade 10', section_name: 'A', roll_no: 1, guardian_name: bodyObj.guardianName || '', guardian_phone: bodyObj.guardianPhone || '', address: 'Kathmandu', photo_url: '' });
      return sisoResp(200, { message: 'Admitted student over SISO' });
    }
    if (p === '/api/students/' + (p.split('/')[3] || '') + '/profile'){
      var pidS = Number(p.split('/')[3] || 0);
      var allS = await dbFind('students'), foundS = allS.find(function(x){ return Number(x.id) === pidS; }) || allS[0] || {};
      var allI = (await dbFind('invoices')).filter(function(x){ return Number(x.student_id) === pidS; });
      var allM = (await dbFind('exam_marks')).filter(function(x){ return Number(x.student_id) === pidS; }).map(function(x){ return Object.assign({}, x, { subject_name: 'Mathematics' }); });
      return sisoResp(200, { student: foundS, attendance: { ratePct: 92 }, feeDueRs: allI.reduce(function(a,b){ return a + Math.max(0, Number(b.total_amount) - Number(b.paid_amount)); }, 0), invoices: allI, marks: allM });
    }
    if (p.indexOf('/api/students/') === 0){
      var sparts = p.split('/').filter(Boolean);
      var sid = Number(sparts[2] || 0);
      if (m === 'PUT'){ await dbPatch('students', sid, { full_name: bodyObj.fullName, guardian_name: bodyObj.guardianName, guardian_phone: bodyObj.guardianPhone, dob_bs: bodyObj.dobBs, address: bodyObj.address }); return sisoResp(200, { message: 'Student updated' }); }
      if (m === 'DELETE'){ await dbDel('students', sid); return sisoResp(200, { message: 'Student deleted' }); }
    }
    if (p === '/api/students/import-csv' && m === 'POST'){
      var lines = String(bodyObj.csvText || '').split('\n').filter(Boolean);
      for (var ci = 0; ci < lines.length; ci++){
        var f = lines[ci].split(',');
        await dbPut('students', { admission_no: f[0], full_name: f[1], gender: f[2] || 'M', dob_bs: f[3] || '2070-01-01', class_id: 3, class_name: f[4] || 'Grade 10', section_name: f[5] || 'A', roll_no: ci + 10, guardian_name: f[6] || '', guardian_phone: f[7] || '' });
      }
      return sisoResp(200, { imported: lines.length, message: 'CSV imported over SISO' });
    }

    if (p === '/api/inquiries' && m === 'GET'){ return sisoResp(200, { rows: await dbFind('inquiries') }); }
    if (p === '/api/inquiries' && m === 'POST'){ await dbPut('inquiries', { student_name: bodyObj.studentName, target_class: bodyObj.targetClass || 'Grade 10', guardian_name: bodyObj.guardianName || '', guardian_phone: bodyObj.guardianPhone || '', source: bodyObj.source || 'walk-in', status: 'open' }); return sisoResp(200, { message: 'Inquiry logged' }); }
    if (p.indexOf('/api/inquiries/') === 0 && p.slice(-8) === '/convert'){
      var iqId = Number(p.split('/')[3] || 0);
      var iqs = await dbFind('inquiries'), iq = iqs.find(function(x){ return Number(x.id) === iqId; });
      if (iq){ await dbPatch('inquiries', iqId, { status: 'admitted' }); await dbPut('students', { admission_no: 'ADM-INQ-' + iqId, full_name: iq.student_name, gender: 'M', dob_bs: '2070-01-01', class_id: 3, class_name: iq.target_class || 'Grade 10', section_name: 'A', roll_no: 50 + iqId, guardian_name: iq.guardian_name, guardian_phone: iq.guardian_phone }); }
      return sisoResp(200, { message: 'Converted to student' });
    }

    if (p === '/api/teachers' && m === 'GET'){ return sisoResp(200, { rows: await dbFind('teachers') }); }
    if (p === '/api/teachers/assignments' && m === 'GET'){ return sisoResp(200, { rows: await dbFind('teacher_assign') }); }
    if (p === '/api/teachers/assignments' && m === 'POST'){ await dbPut('teacher_assign', { teacher_id: bodyObj.teacherUserId, teacher_name: 'Ramesh Adhikari', class_id: bodyObj.classId, class_name: 'Grade 10', section_id: bodyObj.sectionId, section_name: 'A', subject_id: bodyObj.subjectId, subject_code: 'MTH-10', subject_name: 'Mathematics', is_class_teacher: 1 }); return sisoResp(200, { message: 'Subject assigned' }); }
    if (p.indexOf('/api/teachers/') === 0){
      var tid = Number(p.split('/')[3] || 0);
      if (p.slice(-8) === '/profile'){
        var ts = await dbFind('teachers'), tu = ts.find(function(x){ return Number(x.id) === tid; }) || ts[0] || {};
        return sisoResp(200, { teacher: tu, assignments: await dbFind('teacher_assign'), leaves: await dbFind('hr_leaves'), payroll: await dbFind('payroll') });
      }
      if (m === 'PUT'){ await dbPatch('teachers', tid, { full_name: bodyObj.fullName, phone: bodyObj.phone, email: bodyObj.email }); return sisoResp(200, { message: 'Teacher updated' }); }
    }

    if (p === '/api/users' && m === 'GET'){ return sisoResp(200, { rows: await dbFind('users') }); }
    if (p === '/api/users' && m === 'POST'){ await dbPut('users', { username: bodyObj.username, full_name: bodyObj.fullName, role: bodyObj.role || 'teacher', phone: bodyObj.phone || '', email: bodyObj.email || '', is_active: 1 }); return sisoResp(200, { message: 'User added' }); }
    if (p.indexOf('/api/users/') === 0 && m === 'PUT'){
      var upPatch = {};
      if (bodyObj.role !== undefined) upPatch.role = bodyObj.role;
      if (bodyObj.isActive !== undefined) upPatch.is_active = bodyObj.isActive ? 1 : 0;
      await dbPatch('users', Number(p.split('/')[3] || 0), upPatch);
      return sisoResp(200, { message: 'User updated' });
    }
    if (p === '/api/roles'){
      var uAll = await dbFind('users'), rCnt = {};
      uAll.forEach(function(u){
        var rk = String(u.role || 'student').toLowerCase();
        if (!rCnt[rk]) rCnt[rk] = { total: 0, active: 0 };
        rCnt[rk].total++;
        if (Number(u.is_active || 1)) rCnt[rk].active++;
      });
      return sisoResp(200, { roles: Object.keys(ROLES_MAP).map(function(rk){
        var c = rCnt[rk] || { total: 0, active: 0 };
        return { role: rk, userCount: c.total, activeCount: c.active, modules: ROLES_MAP[rk].join(', ') };
      }) });
    }

    if (p === '/api/academic/overview'){ return sisoResp(200, { classes: await dbFind('classes'), sections: await dbFind('sections'), subjects: await dbFind('subjects') }); }
    if (p === '/api/academic/classes' && m === 'POST'){ await dbPut('classes', { name: bodyObj.gradeName || bodyObj.name, numeric_order: Number(bodyObj.numericOrder || 10) }); return sisoResp(200, { message: 'Class created' }); }
    if (p.indexOf('/api/academic/classes/') === 0 && m === 'PUT'){ await dbPatch('classes', Number(p.split('/')[4] || 0), { name: bodyObj.name, numeric_order: Number(bodyObj.numericOrder || 10) }); return sisoResp(200, { message: 'Class updated' }); }
    if (p === '/api/academics/subjects' && m === 'POST'){ await dbPut('subjects', { class_id: Number(bodyObj.classId || 3), class_name: 'Grade 10', code: bodyObj.code, name: bodyObj.name, th_full: Number(bodyObj.thFull || 75), pr_full: Number(bodyObj.prFull || 25), credit_hour: 4 }); return sisoResp(200, { message: 'Subject created' }); }
    if (p === '/api/academics/sessions'){ return sisoResp(200, { rows: await dbFind('sessions') }); }
    if (p === '/api/syllabi'){ if (m === 'POST') { await dbPut('syllabi', { class_id: bodyObj.classId, class_name: 'Grade 10', subject_id: bodyObj.subjectId, subject_name: 'Subject', title: bodyObj.title, units_summary: bodyObj.unitsSummary }); return sisoResp(200, { message: 'Saved syllabus' }); } return sisoResp(200, { rows: await dbFind('syllabi') }); }
    if (p === '/api/lessons'){ if (m === 'POST') { await dbPut('lessons', { class_id: bodyObj.classId, class_name: 'Grade 10', subject_id: bodyObj.subjectId, subject_name: 'Subject', lesson_bs: '2083-09-01', topic: bodyObj.topic, status: bodyObj.status || 'planned' }); return sisoResp(200, { message: 'Lesson saved' }); } return sisoResp(200, { rows: await dbFind('lessons') }); }
    if (p === '/api/academic/timetable'){ if (m === 'POST') { await dbPut('timetable', { class_id: bodyObj.classId, class_name: 'Grade 10', section_id: bodyObj.sectionId, section_name: 'A', day_of_week: bodyObj.dayOfWeek, period_no: Number(bodyObj.periodNo || 1), subject_id: bodyObj.subjectId, subject_code: 'MTH-10', room_no: bodyObj.roomNo }); return sisoResp(200, { message: 'Period saved' }); } return sisoResp(200, { rows: await dbFind('timetable') }); }
    if (p.indexOf('/api/academic/timetable/') === 0 && m === 'DELETE'){ await dbDel('timetable', Number(p.split('/')[4] || 0)); return sisoResp(200, { message: 'Period deleted' }); }

    if (p === '/api/attendance'){ return sisoResp(200, { rows: await dbFind('attendance') }); }
    if (p === '/api/attendance/report'){
      var stL = await dbFind('students'), atL = await dbFind('attendance'), aM = {};
      atL.forEach(function(r){ aM[r.student_id] = r.status; });
      return sisoResp(200, { rows: stL.map(function(s){ var pr = aM[s.id] === 'present' ? 1 : 0; return { admission_no: s.admission_no, full_name: s.full_name, class_name: s.class_name, section_name: s.section_name, present_days: pr, absent_days: pr ? 0 : 1, ratePct: pr ? 100 : 0 }; }) });
    }
    if (p === '/api/attendance/bulk' && m === 'POST'){
      var recs = bodyObj.records || [];
      for (var ai = 0; ai < recs.length; ai++) await dbPut('attendance', { id: Number(recs[ai].studentId), student_id: Number(recs[ai].studentId), status: recs[ai].status, date_bs: '2083-09-01' });
      return sisoResp(200, { message: 'Attendance saved' });
    }

    if (p === '/api/library/books'){ if (m === 'POST'){ await dbPut('books', { isbn: bodyObj.isbn, title: bodyObj.title, author: bodyObj.author, total_copies: Number(bodyObj.totalCopies || 5), available_copies: Number(bodyObj.totalCopies || 5) }); return sisoResp(200, { message: 'Book added' }); } return sisoResp(200, { rows: await dbFind('books'), activeIssues: await dbFind('issues') }); }
    if (p === '/api/library/issue' && m === 'POST'){ await dbPut('issues', { book_id: Number(bodyObj.bookId), title: 'Book #' + bodyObj.bookId, user_id: Number(bodyObj.userId || 1), borrower_name: 'Student #' + (bodyObj.userId || 1), issue_bs: '2083-09-01', status: 'issued' }); return sisoResp(200, { message: 'Book issued' }); }
    if (p === '/api/library/return' && m === 'POST'){ await dbDel('issues', Number(bodyObj.issueId || 0)); return sisoResp(200, { message: 'Book returned' }); }

    if (p === '/api/transport/routes'){ if (m === 'POST'){ await dbPut('transport_routes', { route_name: bodyObj.routeName, vehicle_no: 'Ba 2 Kha 9901', monthly_fee: Number(bodyObj.monthlyFee || 1500) }); return sisoResp(200, { message: 'Route saved' }); } return sisoResp(200, { rows: await dbFind('transport_routes') }); }
    if (p === '/api/transport/assignments'){ return sisoResp(200, { rows: await dbFind('transport_assign') }); }
    if (p === '/api/transport/assign' && m === 'POST'){ await dbPut('transport_assign', { student_id: bodyObj.studentId, student_name: 'Student #' + bodyObj.studentId, route_id: bodyObj.routeId, route_name: 'Route #' + bodyObj.routeId, stop_name: bodyObj.stopName || 'Main Chowk', monthly_fee: 1800 }); return sisoResp(200, { message: 'Bus assigned' }); }

    if (p === '/api/fees/structures'){ if (m === 'POST'){ await dbPut('fee_structures', { class_id: bodyObj.classId, class_name: 'Grade 10', head_name: bodyObj.headName, frequency: bodyObj.frequency || 'monthly', amount: Number(bodyObj.amount || 0) }); return sisoResp(200, { message: 'Fee structure saved' }); } return sisoResp(200, { rows: await dbFind('fee_structures') }); }
    if (p === '/api/fees/invoices'){ return sisoResp(200, { rows: await dbFind('invoices') }); }
    if (p === '/api/fees/invoice' && m === 'POST'){ await dbPut('invoices', { invoice_no: 'INV-' + Date.now().toString().slice(-5), student_id: 1, student_name: 'Aarav Karki', bs_month: bodyObj.bsMonth || '2083-Poush', total_amount: 4500, paid_amount: 0, status: 'unpaid' }); return sisoResp(200, { message: 'Invoice generated' }); }
    if (p === '/api/fees/pay' && m === 'POST'){
      var invId = Number(bodyObj.invoiceId || 0), amt = Number(bodyObj.amount || 0), mth = String(bodyObj.method || 'cash');
      var invsAll = await dbFind('invoices'), inv = invsAll.find(function(x){ return Number(x.id) === invId; });
      if (inv){
        var np = Number(inv.paid_amount || 0) + amt;
        var rcpNo = 'RCP-' + String(Date.now()).slice(-6);
        await dbPatch('invoices', invId, { paid_amount: np, status: np >= Number(inv.total_amount) ? 'paid' : 'partial' });
        await dbPut('payments', { receipt_no: rcpNo, paid_bs: '2083-09-01', invoice_id: invId, invoice_no: inv.invoice_no, student_name: inv.student_name, method: mth, amount: amt });
        await postDoubleEntry('2083-09-01', 'asset', 'cash_in_hand_bank', 'income', 'student_fee_' + mth, amt, rcpNo, inv.invoice_no + ' ' + inv.student_name);
        await logAudit('FEE_PAY', 'invoices', invId, 'Paid Rs ' + amt + ' via ' + mth);
      }
      if (mth === 'esewa' || mth === 'khalti' || mth === 'gateway') await sendPaymentGateway(mth.toUpperCase() + '-' + invId, amt);
      return sisoResp(200, { message: 'Paid Rs ' + amt + ' (' + mth.toUpperCase() + ')' + ((mth === 'esewa' || mth === 'khalti') ? ' via Payment Gateway' : '') });
    }
    if (p === '/api/fees/payments'){
      var mf = u.searchParams.get('method') || '', prs = await dbFind('payments');
      if (mf) prs = prs.filter(function(x){ return String(x.method).toLowerCase() === mf.toLowerCase(); });
      return sisoResp(200, { rows: prs });
    }
    if (p === '/api/fees/dues'){
      var ivD = await dbFind('invoices');
      return sisoResp(200, { rows: ivD.filter(function(x){ return Number(x.total_amount) > Number(x.paid_amount); }).map(function(x){ return { admission_no: 'STU-' + x.student_id, full_name: x.student_name, guardian_phone: '9841000001', open_invoices: 1, due_rs: Number(x.total_amount) - Number(x.paid_amount) }; }) });
    }
    if (p === '/api/fees/ledger' || p === '/api/fees/pnl'){
      var leAll = await dbFind('ledger_entries'), pAll = await dbFind('payments'), eAll = await dbFind('expenses');
      var tc = pAll.reduce(function(a,b){ return a + Number(b.amount || 0); }, 0), td = eAll.reduce(function(a,b){ return a + Number(b.amount || 0); }, 0);
      if (p === '/api/fees/pnl'){
        return sisoResp(200, {
          totalIncome: tc, totalExpense: td, netSurplus: tc - td,
          byCategory: [
            { account_type:'income', category:'Tuition & Fees', debit_rs:0, credit_rs:tc },
            { account_type:'expense', category:'Operating Expenses', debit_rs:td, credit_rs:0 }
          ]
        });
      }
      var lDr = leAll.reduce(function(a,b){ return a + Number(b.debit || 0); }, 0), lCr = leAll.reduce(function(a,b){ return a + Number(b.credit || 0); }, 0);
      return sisoResp(200, { totalCredit: lCr, totalDebit: lDr, netProfit: tc - td, entries: leAll.slice().reverse() });
    }
    if (p === '/api/fees/adjust' && m === 'POST'){
      var ajId = Number(bodyObj.invoiceId || 0), ajAmt = Number(bodyObj.amount || 0), ajInv = (await dbFind('invoices')).find(function(x){ return Number(x.id) === ajId; });
      if (ajInv){
        var nt = Math.max(0, Number(ajInv.total_amount || 0) + (bodyObj.type === 'discount' ? -ajAmt : ajAmt));
        await dbPatch('invoices', ajId, { total_amount: nt });
      }
      return sisoResp(200, { message: 'Invoice adjusted' });
    }
    if (p === '/api/fees/statement'){
      var sidS = Number(u.searchParams.get('studentId') || 1), ivS = (await dbFind('invoices')).filter(function(x){ return Number(x.student_id) === sidS; });
      var tb = ivS.reduce(function(a,b){ return a + Number(b.total_amount || 0); }, 0), tp = ivS.reduce(function(a,b){ return a + Number(b.paid_amount || 0); }, 0);
      return sisoResp(200, { totalBilled: tb, totalPaid: tp, balanceDue: Math.max(0, tb - tp) });
    }
    if (p === '/api/fees/trial-balance'){
      var tbLe = await dbFind('ledger_entries'), mapTb = {};
      tbLe.forEach(function(row){
        var tp = row.account_type || 'asset', cat = row.category || 'general', k = tp + '|' + cat;
        if (!mapTb[k]) mapTb[k] = { account_type: tp, category: cat, total_debit: 0, total_credit: 0, balance: 0 };
        mapTb[k].total_debit += Number(row.debit || 0);
        mapTb[k].total_credit += Number(row.credit || 0);
        mapTb[k].balance = mapTb[k].total_debit - mapTb[k].total_credit;
      });
      return sisoResp(200, { rows: Object.keys(mapTb).map(function(k){ return mapTb[k]; }) });
    }
    if (p === '/api/fees/balance-sheet'){
      var bsLe = await dbFind('ledger_entries'), incBs = 0, expBs = 0, accMap = {};
      bsLe.forEach(function(r){
        var k = (r.account_type || 'asset') + '|' + (r.category || 'general');
        if (!accMap[k]) accMap[k] = { tp: r.account_type, cat: r.category, dr: 0, cr: 0 };
        accMap[k].dr += Number(r.debit || 0); accMap[k].cr += Number(r.credit || 0);
        if (r.account_type === 'income') incBs += Number(r.credit || 0) - Number(r.debit || 0);
        else if (r.account_type === 'expense') expBs += Number(r.debit || 0) - Number(r.credit || 0);
      });
      var outBs = [];
      Object.keys(accMap).forEach(function(k){
        var a = accMap[k];
        if (a.tp === 'asset') outBs.push({ side: 'asset', category: a.cat, amount: a.dr - a.cr });
        else if (a.tp === 'liability' || a.tp === 'equity') outBs.push({ side: 'liability', category: a.cat, amount: a.cr - a.dr });
      });
      outBs.push({ side: 'liability', category: 'Retained Surplus (Income-Expense)', amount: incBs - expBs });
      return sisoResp(200, { rows: outBs });
    }
    if (p === '/api/fees/fiscal-years'){
      if (m === 'POST'){ await dbPut('fiscal_years', { name: bodyObj.name || 'FY 2084/85 BS', start_bs: bodyObj.startBs || '2084-04-01', end_bs: bodyObj.endBs || '2085-03-31', status: 'open', closed_at: '-' }); await logAudit('FISCAL_CREATE', 'fiscal_years', 0, bodyObj.name || 'FY'); return sisoResp(200, { message: 'Fiscal year created' }); }
      return sisoResp(200, { rows: await dbFind('fiscal_years') });
    }
    if (p.indexOf('/api/fees/fiscal-years/') === 0 && p.slice(-6) === '/close'){
      var fyLe = await dbFind('ledger_entries');
      var fDr = fyLe.reduce(function(a,b){ return a + Number(b.debit || 0); }, 0), fCr = fyLe.reduce(function(a,b){ return a + Number(b.credit || 0); }, 0);
      if (Math.abs(fDr - fCr) > 0.01) return sisoResp(400, { error: 'Cannot close unbalanced fiscal year' });
      var fyId = Number(p.split('/')[4] || 0);
      if (fyId) await dbPatch('fiscal_years', fyId, { status: 'closed', closed_at: '2083-09-01' });
      await logAudit('FISCAL_CLOSE', 'fiscal_years', fyId, 'Closed balanced FY');
      return sisoResp(200, { message: 'Fiscal year closed' });
    }
    if (p === '/api/fees/opening-balances'){ return sisoResp(200, { rows: await dbFind('opening_balances') }); }
    if (p === '/api/inventory/items'){
      if (m === 'POST'){ await dbPut('inventory_items', { code: bodyObj.code || ('INV-' + Date.now().toString().slice(-4)), name: bodyObj.name || 'Item', unit: bodyObj.unit || 'pcs', quantity: Number(bodyObj.quantity || 0), reorder_level: Number(bodyObj.reorderLevel || 5), location: bodyObj.location || '-' }); return sisoResp(200, { message: 'Inventory item added' }); }
      return sisoResp(200, { rows: await dbFind('inventory_items') });
    }
    if (p === '/api/inventory/low-stock'){
      var allInv = await dbFind('inventory_items');
      return sisoResp(200, { rows: allInv.filter(function(it){ return Number(it.reorder_level || 0) > 0 && Number(it.quantity || 0) <= Number(it.reorder_level || 0); }) });
    }
    if (p === '/api/inventory/stock' && m === 'POST'){
      var itId = Number(bodyObj.itemId || 0), dQty = Number(bodyObj.quantity || 0), tType = String(bodyObj.type || 'in');
      var curIt = (await dbFind('inventory_items')).find(function(x){ return Number(x.id) === itId; });
      if (!curIt) return sisoResp(404, { error: 'Item not found' });
      if (tType === 'adjust' ? (dQty < 0) : (dQty <= 0)) return sisoResp(400, { error: 'Invalid stock quantity' });
      var oldQ = Number(curIt.quantity || 0);
      if (tType === 'out' && dQty > oldQ) return sisoResp(400, { error: 'Insufficient stock (' + oldQ + ' available)' });
      var newQ = tType === 'out' ? (oldQ - dQty) : (tType === 'adjust' ? dQty : (oldQ + dQty));
      await dbPatch('inventory_items', itId, { quantity: newQ });
      await logAudit('STOCK_' + tType.toUpperCase(), 'inventory_items', itId, 'Qty ' + oldQ + ' -> ' + newQ);
      return sisoResp(200, { message: 'Stock updated over SISO' });
    }

    if (p === '/api/expenses'){
      if (m === 'POST'){
        var exNo = 'EXP-' + String(Date.now()).slice(-4), exAmt = Number(bodyObj.amount || 0), exCat = bodyObj.category || 'general';
        await dbPut('expenses', { voucher_no: exNo, expense_bs: '2083-09-01', category: exCat, paid_to: bodyObj.paidTo || '', amount: exAmt, note: bodyObj.note || '' });
        await postDoubleEntry('2083-09-01', 'expense', exCat, 'asset', 'cash_in_hand_bank', exAmt, exNo, bodyObj.paidTo || '');
        await logAudit('EXPENSE_POST', 'expenses', 0, exNo + ' Rs ' + exAmt);
        return sisoResp(200, { message: 'Expense posted (double-entry)' });
      }
      var exR = await dbFind('expenses');
      return sisoResp(200, { total: exR.reduce(function(a,b){ return a + Number(b.amount || 0); }, 0), rows: exR });
    }

    if (p === '/api/exams'){ if (m === 'POST'){ await dbPut('exams', { name: bodyObj.name, term_no: Number(bodyObj.termNo || 1), start_bs: bodyObj.startBs || '2083-09-10', status: 'draft' }); return sisoResp(200, { message: 'Exam created' }); } return sisoResp(200, { rows: await dbFind('exams') }); }
    if (p === '/api/exams/rules'){ if (m === 'POST'){ await dbPut('exam_rules', { exam_id: bodyObj.examId, exam_name: 'Term Exam', class_id: bodyObj.classId, class_name: 'Grade 10', subject_id: bodyObj.subjectId, subject_code: 'MTH-10', subject_name: 'Math', exam_bs: bodyObj.examBs, room_no: bodyObj.roomNo, total_marks: 100, pass_marks: Number(bodyObj.passMarks || 35) }); return sisoResp(200, { message: 'Rule saved' }); } return sisoResp(200, { rows: await dbFind('exam_rules') }); }
    if (p === '/api/exams/grading-scales'){ if (m === 'POST'){ await dbPut('grading_scales', { grade_letter: bodyObj.gradeLetter, min_pct: bodyObj.minPct, max_pct: bodyObj.maxPct, grade_point: String(bodyObj.gradePoint || '4.0'), remarks: bodyObj.remarks }); return sisoResp(200, { message: 'Scale saved' }); } return sisoResp(200, { rows: await dbFind('grading_scales') }); }
    if (p === '/api/exams/marks-sheet'){
      var mStu = await dbFind('students');
      return sisoResp(200, { rows: mStu.map(function(s){ return { student_id: s.id, roll_no: s.roll_no, admission_no: s.admission_no, full_name: s.full_name, th_obtained: 68, pr_obtained: 23, final_grade: 'A+' }; }) });
    }
    if (p === '/api/exams/marks' && m === 'POST'){ return sisoResp(200, { saved: (bodyObj.entries || []).length, message: 'Marks saved' }); }
    if (p.indexOf('/api/exams/') === 0 && p.slice(-7) === '/ledger'){
      var lStu = await dbFind('students');
      return sisoResp(200, {
        topper: (lStu[0] && lStu[0].full_name) || 'Aarav Karki',
        passCount: lStu.length,
        rows: lStu.map(function(s, idx){ return { rank: idx + 1, admission_no: s.admission_no, full_name: s.full_name, subject_count: 3, total_marks: Math.max(210, 285 - idx * 8), weighted_gpa: (4.0 - idx * 0.1).toFixed(2), division: idx < 3 ? 'Distinction' : 'First' }; })
      });
    }
    if (p.indexOf('/api/exams/') === 0 && p.slice(-8) === '/publish'){
      var exId = Number(p.split('/')[3] || 0);
      if (exId) await dbPatch('exams', exId, { status: 'published' });
      return sisoResp(200, { message: 'Exam results published' });
    }
    if (p === '/api/academic/promote' && m === 'POST'){ return sisoResp(200, { message: 'Student promoted' }); }
    if (p === '/api/academics/sessions/activate' && m === 'POST'){ return sisoResp(200, { message: 'Session activated' }); }
    if (p === '/api/exams/report' || p === '/api/exams/transcript'){
      return sisoResp(200, { gpa: '3.85', cumulativeGpa: '3.85', rows: [{ subject_name: 'Mathematics', th_obtained: 70, pr_obtained: 24, final_grade: 'A+', gpa: '4.0' }], terms: [{ exam_name: 'First Term 2083', term_no: 1, total_obtained: 540, term_gpa: '3.85' }] });
    }

    if (p === '/api/hr/leaves'){ if (m === 'POST'){ await dbPut('hr_leaves', { user_id: 2, full_name: (CUR_USER && CUR_USER.fullName) || 'Staff', leave_type: bodyObj.leaveType || 'casual', from_bs: bodyObj.fromBs, to_bs: bodyObj.toBs, reason: bodyObj.reason || '', status: 'pending' }); return sisoResp(200, { message: 'Leave applied' }); } return sisoResp(200, { rows: await dbFind('hr_leaves') }); }
    if (p === '/api/hr/leaves/decide'){ await dbPatch('hr_leaves', Number(bodyObj.leaveId || 0), { status: bodyObj.status || 'approved' }); return sisoResp(200, { message: 'Leave updated' }); }
    if (p === '/api/hr/attendance'){ if (m === 'POST'){ var hrR = bodyObj.records || []; for (var hi = 0; hi < hrR.length; hi++) await dbPut('hr_attendance', { id: Number(hrR[hi].userId), user_id: Number(hrR[hi].userId), status: hrR[hi].status, date_bs: '2083-09-01' }); return sisoResp(200, { message: 'Staff attendance saved' }); } return sisoResp(200, { rows: await dbFind('hr_attendance') }); }
    if (p === '/api/hr/payroll'){ return sisoResp(200, { rows: await dbFind('payroll') }); }
    if (p === '/api/hr/payroll/run'){ var np = Number(bodyObj.basicSalary||0) + Number(bodyObj.allowances||0) - Number(bodyObj.deductions||0); await dbPut('payroll', { user_id: bodyObj.userId, full_name: 'Staff #' + bodyObj.userId, bs_month: bodyObj.bsMonth, basic_salary: bodyObj.basicSalary, allowances: bodyObj.allowances, deductions: bodyObj.deductions, net_pay: np }); return sisoResp(200, { message: 'Payroll posted' }); }

    if (p === '/api/assignments'){ if (m === 'POST'){ await dbPut('assignments', { class_id: bodyObj.classId, class_name: 'Grade 10', subject_id: bodyObj.subjectId, subject_name: 'Math', title: bodyObj.title, description: bodyObj.description, due_bs: bodyObj.dueBs, submission_count: 0 }); return sisoResp(200, { message: 'Homework posted' }); } return sisoResp(200, { rows: await dbFind('assignments') }); }
    if (p === '/api/assignments/submissions'){ return sisoResp(200, { rows: await dbFind('submissions') }); }
    if (p === '/api/assignments/submit' && m === 'POST'){ await dbPut('submissions', { assignment_id: Number(bodyObj.assignmentId || 1), assignment_title: 'Homework #' + bodyObj.assignmentId, student_id: 1, student_name: (CUR_USER && CUR_USER.fullName) || 'Student', submission_text: bodyObj.submissionText || '', status: 'submitted', marks_awarded: 0 }); return sisoResp(200, { message: 'Homework submitted' }); }
    if (p === '/api/assignments/grade' && m === 'POST'){ await dbPatch('submissions', Number(bodyObj.submissionId || 1), { status: 'graded', marks_awarded: Number(bodyObj.marksAwarded || 18) }); return sisoResp(200, { message: 'Graded' }); }

    if (p === '/api/messages/peers'){
      var prU = await dbFind('users');
      if (!prU.length) prU = (await dbFind('teachers')).concat([{ id:2, full_name:'Principal Admin', username:'admin', role:'admin' }]);
      return sisoResp(200, { rows: prU.map(function(u){ return { id: u.id, full_name: u.full_name, username: u.username, role: u.role }; }) });
    }
    if (p === '/api/messages'){ if (m === 'POST'){ await dbPut('messages', { sender_id: 101, sender_name: (CUR_USER && CUR_USER.fullName) || 'Admin', receiver_id: Number(bodyObj.receiverUserId || 2), subject: bodyObj.subject || '', message: bodyObj.message || '', attachment_url: bodyObj.attachmentUrl || '', sent_at: '2083-09-01' }); return sisoResp(200, { message: 'Message sent over SISO' }); } var ms = await dbFind('messages'); return sisoResp(200, { rows: ms.map(function(x){ return Object.assign({}, x, { sender_user_id: x.sender_id, sender_role: 'admin' }); }) }); }

    if (p === '/api/media'){ return sisoResp(200, { rows: await dbFind('media_files') }); }
    if (p === '/api/media/upload' && m === 'POST'){
      var rawBytes = String(bodyObj.dataBase64 || bodyObj.filename || 'file');
      var upR = await origFetch(BASE + '/media/upload', { method: 'POST', headers: { 'Authorization': 'Bearer ' + TOKEN }, body: rawBytes });
      if (upR.status >= 400) return sisoResp(upR.status, { error: 'Forbidden: Role cannot upload media' });
      var upP = parseServerSiso(await upR.text());
      var sha = (upP.kv && upP.kv.sha256) || 'sha';
      await dbPut('media_files', { tail: bodyObj.tail || 'general', entity_id: Number(bodyObj.entityId || 0), filename: bodyObj.filename || 'upload.bin', mime_type: bodyObj.mimeType || 'application/octet-stream', size_bytes: rawBytes.length, sha256: sha, disk_uri: '/media/get/' + sha });
      return sisoResp(200, { url: '/media/get/' + sha, diskUri: '/media/get/' + sha, message: 'Stored in VDisk' });
    }
    if (p === '/api/audit-logs'){ return sisoResp(200, { rows: await dbFind('audit_logs') }); }
    if (p === '/api/master/tenants'){ return sisoResp(200, { rows: [{ id: 1, code: 'SCH001', name: 'Danphe Model Secondary School', active_students: (await dbFind('students')).length }] }); }

    return sisoResp(200, { rows: [], message: 'OK (SISO)' });
  }

  async function openSisoDocument(rawHref){
    var u = new URL(rawHref, location.origin), p = u.pathname;
    if (p.indexOf('/t/') === 0){ var sl = p.indexOf('/', 3); p = sl >= 0 ? p.slice(sl) : '/'; }
    if (p === '/api/academic/iemis.csv'){
      var st = await dbFind('students');
      var csv = 'admission_no,full_name,gender,dob_bs,class_name,section_name,roll_no,guardian_name,guardian_phone\n' +
        st.map(function(r){ return [r.admission_no,r.full_name,r.gender,r.dob_bs,r.class_name,r.section_name,r.roll_no,r.guardian_name,r.guardian_phone].join(','); }).join('\n');
      var bUrl = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
      var a = document.createElement('a'); a.href = bUrl; a.download = 'danphe_iemis_2083.csv'; document.body.appendChild(a); a.click(); a.remove();
      return;
    }
    var rowsHtml = '';
    if (p.indexOf('/api/fees/receipt/') === 0){
      var rid = Number(p.split('/')[4] || 0), invR = (await dbFind('invoices')).find(function(x){ return Number(x.id) === rid; }) || {};
      rowsHtml = '<p><b>Invoice:</b> ' + escPipe(invR.invoice_no || rid) + ' | <b>Student:</b> ' + escPipe(invR.student_name || '-') + '</p><p><b>Month:</b> ' + escPipe(invR.bs_month || '-') + ' | <b>Billed:</b> Rs ' + (invR.total_amount || 0) + ' | <b>Paid:</b> Rs ' + (invR.paid_amount || 0) + '</p>';
    } else if (p.indexOf('/api/students/') === 0){
      var psid = Number(p.split('/')[3] || 0), stR = (await dbFind('students')).find(function(x){ return Number(x.id) === psid; }) || {};
      rowsHtml = '<p><b>Certificate for:</b> ' + escPipe(stR.full_name || '-') + ' (' + escPipe(stR.admission_no || '-') + ')</p><p><b>Class:</b> ' + escPipe(stR.class_name || '') + '-' + escPipe(stR.section_name || '') + ' | <b>Guardian:</b> ' + escPipe(stR.guardian_name || '-') + '</p>';
    } else if (p.indexOf('/api/exams/') === 0){
      var xsid = Number(u.searchParams.get('studentId') || 1), xSt = (await dbFind('students')).find(function(x){ return Number(x.id) === xsid; }) || {};
      var xMk = (await dbFind('exam_marks')).filter(function(x){ return Number(x.student_id) === xsid; });
      rowsHtml = '<p><b>Student:</b> ' + escPipe(xSt.full_name || '-') + ' (' + escPipe(xSt.admission_no || '-') + ')</p><table><tr><th>Subject</th><th>TH</th><th>PR</th><th>Grade</th><th>GPA</th></tr>' +
        xMk.map(function(m){ return '<tr><td>Subject #' + m.subject_id + '</td><td>' + m.th_obtained + '</td><td>' + m.pr_obtained + '</td><td>' + escPipe(m.final_grade) + '</td><td>' + escPipe(m.gpa) + '</td></tr>'; }).join('') + '</table>';
    } else if (p.indexOf('/api/hr/payroll/') === 0){
      var yid = Number(p.split('/')[4] || 0), yPr = (await dbFind('payroll')).find(function(x){ return Number(x.id) === yid; }) || {};
      rowsHtml = '<p><b>Employee:</b> ' + escPipe(yPr.full_name || '-') + ' | <b>Month:</b> ' + escPipe(yPr.bs_month || '-') + '</p><p><b>Basic:</b> Rs ' + (yPr.basic_salary || 0) + ' | <b>Net Paid:</b> Rs ' + (yPr.net_pay || 0) + '</p>';
    }
    var html = '<html><head><title>Danphe School Document</title><style>body{font-family:system-ui,sans-serif;padding:24px;max-width:720px;margin:auto;color:#0f172a}table{width:100%;border-collapse:collapse;margin-top:12px}th,td{border:1px solid #cbd5e1;padding:8px;text-align:left}</style></head><body>' +
      '<h2>Danphe Model Secondary School (' + TENANT.toUpperCase() + ')</h2><hr/><h3>Official SISO Generated Record: ' + p + '</h3>' + rowsHtml +
      '<p>Generated live over Zero-Endpoint SISO1 DualBus (2083 BS).</p><button onclick="window.print()">Print / Save PDF</button></body></html>';
    var url = URL.createObjectURL(new Blob([html], { type: 'text/html;charset=utf-8' }));
    origOpen(url, '_blank');
  }

  var origOpen = window.open.bind(window);
  window.open = function(url, target, feat){
    if (url && String(url).indexOf('/api/') >= 0){ void openSisoDocument(String(url)); return null; }
    return origOpen(url, target, feat);
  };
  document.addEventListener('click', function(e){
    var lnk = e.target && e.target.closest ? e.target.closest('a[href*="/api/"]') : null;
    if (lnk){ e.preventDefault(); void openSisoDocument(lnk.getAttribute('href')); }
  }, true);

  window.fetch = function(input, init){
    var url = typeof input === 'string' ? input : (input && input.url ? input.url : '');
    var abs = new URL(url, location.origin);
    var p = abs.pathname;
    if (p.indexOf('/api/') >= 0 || p === '/action'){
      return routeApiRequest(url, init);
    }
    return origFetch(input, init);
  };

  if (typeof OrigES === 'function'){
    window.EventSource = function(url, cfg){
      if (String(url).indexOf('/events') >= 0){
        if (!TOKEN) return { addEventListener:function(){}, close:function(){}, onmessage:null };
        return new OrigES(BASE + '/rx/stream?token=' + encodeURIComponent(TOKEN), cfg);
      }
      return new OrigES(url, cfg);
    };
  }
})();
