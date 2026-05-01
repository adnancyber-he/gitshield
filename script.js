
const PATTERNS=[
  {name:'AWS Access Key',       sev:'critical', re:/AKIA[0-9A-Z]{16}/g,                                                                              rx:true},
  {name:'AWS Secret Key',       sev:'critical', re:/(?:aws[_\-\s]?secret|aws[_\-\s]?key)[^\n]{0,30}["'\s:=]+([A-Za-z0-9\/+]{40})/gi, g:1,          rx:true},
  {name:'GitHub Token',         sev:'critical', re:/ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}/g,                                              rx:true},
  {name:'Slack Token',          sev:'critical', re:/xox[baprs]-[A-Za-z0-9-]+/g,                                                                     rx:true},
  {name:'Stripe Secret Key',    sev:'critical', re:/sk_live_[A-Za-z0-9]{24,}/g,                                                                     rx:true},
  {name:'Stripe Pub Key',       sev:'high',     re:/pk_live_[A-Za-z0-9]{24,}/g,                                                                     rx:false},
  {name:'Google API Key',       sev:'high',     re:/AIza[0-9A-Za-z\-_]{35}/g,                                                                       rx:true},
  {name:'Twilio SID',           sev:'high',     re:/AC[a-z0-9]{32}/g,                                                                               rx:false},
  {name:'SendGrid Key',         sev:'critical', re:/SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/g,                                                    rx:true},
  {name:'Mailchimp Key',        sev:'high',     re:/[a-f0-9]{32}-us\d{1,2}/g,                                                                       rx:true},
  {name:'Shopify Token',        sev:'critical', re:/shpss_[A-Za-z0-9]{32}|shpat_[A-Za-z0-9]{32}/g,                                                 rx:true},
  {name:'Hardcoded Password',   sev:'critical', re:/(?:password|passwd|pwd)\s*[=:]\s*["']([^"']{8,})["']/gi, g:1,                                   rx:true},
  {name:'Secret Variable',      sev:'high',     re:/(?:secret|api_secret|client_secret)\s*[=:]\s*["']([^"']{8,})["']/gi, g:1,                      rx:true},
  {name:'Bearer Token',         sev:'high',     re:/Bearer\s+[A-Za-z0-9\-._~+\/]+=*/g,                                                              rx:true},
  {name:'Basic Auth URL',       sev:'critical', re:/https?:\/\/[^:@\s]+:[^@\s]+@[^\s]+/g,                                                          rx:true},
  {name:'RSA Private Key',      sev:'critical', re:/-----BEGIN RSA PRIVATE KEY-----/g,                                                              rx:false},
  {name:'EC Private Key',       sev:'critical', re:/-----BEGIN EC PRIVATE KEY-----/g,                                                               rx:false},
  {name:'PGP Private Key',      sev:'critical', re:/-----BEGIN PGP PRIVATE KEY BLOCK-----/g,                                                       rx:false},
  {name:'OpenSSH Private Key',  sev:'critical', re:/-----BEGIN OPENSSH PRIVATE KEY-----/g,                                                         rx:false},
  {name:'MongoDB URI',          sev:'critical', re:/mongodb(\+srv)?:\/\/[^\s"']+/g,                                                                 rx:true},
  {name:'PostgreSQL URI',       sev:'critical', re:/postgres(?:ql)?:\/\/[^\s"']+/g,                                                                 rx:true},
  {name:'MySQL URI',            sev:'critical', re:/mysql:\/\/[^\s"']+/g,                                                                           rx:true},
  {name:'Redis URI',            sev:'high',     re:/redis:\/\/:[^@\s]+@[^\s]+/g,                                                                    rx:true},
  {name:'Azure Conn String',    sev:'critical', re:/DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[^;]+/g,                            rx:true},
  {name:'Docker Auth Config',   sev:'high',     re:/"auth"\s*:\s*"[A-Za-z0-9+\/=]{20,}"/g,                                                         rx:true},
  {name:'Crypto Private Key',   sev:'critical', re:/[0-9a-fA-F]{64}(?![0-9a-fA-F])/g,                                                              rx:true},
];

const SENS_FILES=[
  {p:/\.env$/i,                                          n:'.env file',          s:'critical'},
  {p:/\.env\.(local|prod|production|staging|dev)$/i,     n:'.env config',        s:'critical'},
  {p:/id_rsa$/i,                                         n:'SSH RSA private key',s:'critical'},
  {p:/id_dsa$/i,                                         n:'SSH DSA private key',s:'critical'},
  {p:/id_ecdsa$/i,                                       n:'SSH ECDSA key',      s:'critical'},
  {p:/\.pem$/i,                                          n:'PEM certificate',    s:'critical'},
  {p:/\.p12$/i,                                          n:'PKCS12 bundle',      s:'critical'},
  {p:/credentials\.json$/i,                              n:'GCP credentials',    s:'critical'},
  {p:/\.htpasswd$/i,                                     n:'.htpasswd file',     s:'high'},
  {p:/secrets\.ya?ml$/i,                                 n:'secrets YAML',       s:'critical'},
  {p:/database\.yml$/i,                                  n:'database config',    s:'high'},
  {p:/wp-config\.php$/i,                                 n:'WordPress config',   s:'high'},
  {p:/\.npmrc$/i,                                        n:'.npmrc (tokens)',    s:'high'},
  {p:/\.netrc$/i,                                        n:'.netrc credentials', s:'critical'},
];

const SCAN_EXT=['.env','.json','.yaml','.yml','.js','.ts','.py','.rb','.php','.go','.sh','.bash','.conf','.config','.ini','.toml','.tf','.tfvars'];

let stats={repos:0,crit:0,high:0,files:0};

function getH(){
  const t=document.getElementById('gh-token').value.trim();
  const h={'Accept':'application/vnd.github.v3+json'};
  if(t)h['Authorization']=`token ${t}`;
  return h;
}

async function gf(url){
  const r=await fetch(url,{headers:getH()});
  if(r.status===403)throw new Error('Rate limit hit. Add a GitHub token to get 5000 req/hr.');
  if(r.status===404)throw new Error('User not found.');
  if(!r.ok)throw new Error(`GitHub API: ${r.status}`);
  return r.json();
}

function redact(s){
  if(!s||s.length<6)return s;
  const n=Math.min(3,Math.floor(s.length*.2));
  return s.slice(0,n)+'•••••'+s.slice(-n);
}

function log(msg,cls=''){
  const el=document.getElementById('prog-log');
  const d=document.createElement('div');
  d.className='plog'+(cls?' '+cls:'');
  d.textContent=msg;
  el.appendChild(d);
  el.scrollTop=el.scrollHeight;
  if(el.children.length>100)el.removeChild(el.firstChild);
}

function setP(pct,status){
  document.getElementById('prog-fill').style.width=pct+'%';
  document.getElementById('prog-num').textContent=pct+'%';
  if(status)document.getElementById('prog-status').textContent=status;
}

function showErr(m){const e=document.getElementById('err-bar');e.textContent='error: '+m;e.style.display='block';}
function hideErr(){document.getElementById('err-bar').style.display='none';}
const sleep=ms=>new Promise(r=>setTimeout(r,ms));

async function getRepos(u){
  let p=1,a=[];
  while(true){
    const d=await gf(`https://api.github.com/users/${u}/repos?per_page=100&page=${p}&type=public`);
    if(!d.length)break;a.push(...d);if(d.length<100)break;p++;
  }
  return a;
}

async function getTree(o,r,b){
  try{const d=await gf(`https://api.github.com/repos/${o}/${r}/git/trees/${b}?recursive=1`);return d.tree||[];}
  catch{return[];}
}

async function getContent(o,r,p){
  try{
    const d=await gf(`https://api.github.com/repos/${o}/${r}/contents/${encodeURIComponent(p)}`);
    if(d.encoding==='base64'&&d.content)return atob(d.content.replace(/\n/g,''));
  }catch{}return null;
}

function scanContent(content,path){
  const out=[];
  for(const sf of SENS_FILES){
    if(sf.p.test(path)){out.push({type:sf.n,sev:sf.s,match:null,file:path,isFile:true});break;}
  }
  if(!content)return out;
  for(const pat of PATTERNS){
    const rx=new RegExp(pat.re.source,pat.re.flags);
    let m;
    while((m=rx.exec(content))!==null){
      let raw=pat.g?m[pat.g]:m[0];
      if(!raw||raw.length<6)continue;
      out.push({type:pat.name,sev:pat.sev,match:pat.rx?redact(raw):raw.slice(0,72)+(raw.length>72?'…':''),file:path});
      if(out.length>60)break;
    }
    if(out.length>60)break;
  }
  return out;
}

function shouldScan(path,size){
  if(size>500000)return false;
  const lo=path.toLowerCase();
  for(const sf of SENS_FILES){if(sf.p.test(lo))return true;}
  for(const ext of SCAN_EXT){if(lo.endsWith(ext))return true;}
  return false;
}

async function startScan(){
  const user=document.getElementById('username').value.trim();
  if(!user){showErr('enter a github username first.');return;}
  hideErr();
  stats={repos:0,crit:0,high:0,files:0};
  document.getElementById('repo-list').innerHTML='';
  ['results-section','summary-section'].forEach(id=>document.getElementById(id).style.display='none');
  document.getElementById('prog-log').innerHTML='';
  document.getElementById('clean-state').style.display='none';
  document.getElementById('prog-section').style.display='block';
  const btn=document.getElementById('btn-scan');
  btn.disabled=true;btn.textContent='running...';

  setP(2,'fetching repo list...');
  log(`→ target: ${user}`);

  try{
    const repos=await getRepos(user);
    if(!repos.length){
      log('no public repositories found.','w');
      setP(100,'done.');
      document.getElementById('clean-state').style.display='block';
      return;
    }
    log(`→ found ${repos.length} public repos`,'ok');
    stats.repos=repos.length;
    const MAX=Math.min(repos.length,30);

    for(let i=0;i<MAX;i++){
      const repo=repos[i];
      setP(Math.round(5+(i/MAX)*90),`scanning ${i+1}/${MAX}: ${repo.name}`);
      log(`  ${repo.name}`);
      const branch=repo.default_branch||'main';
      const tree=await getTree(repo.owner.login,repo.name,branch);
      const files=tree.filter(f=>f.type==='blob'&&shouldScan(f.path,f.size)).slice(0,60);
      const findings=[];

      for(const file of files){
        stats.files++;
        const ph=scanContent(null,file.path);
        if(ph.length){
          const c=await getContent(repo.owner.login,repo.name,file.path);
          const full=scanContent(c,file.path);
          const merged=full.length?full:ph;
          findings.push(...merged.map(f=>({...f,url:`https://github.com/${repo.owner.login}/${repo.name}/blob/${branch}/${file.path}`})));
        }else{
          const ext=file.path.split('.').pop()?.toLowerCase();
          if(['env','json','yaml','yml','sh','bash','tf','tfvars','ini','toml','conf'].includes(ext)){
            const c=await getContent(repo.owner.login,repo.name,file.path);
            if(c){const h=scanContent(c,file.path);findings.push(...h.map(f=>({...f,url:`https://github.com/${repo.owner.login}/${repo.name}/blob/${branch}/${file.path}`})));}
            await sleep(30);
          }
        }
      }

      if(findings.length){
        if(findings.some(f=>f.sev==='critical'))stats.crit++;
        else if(findings.some(f=>f.sev==='high'))stats.high++;
        renderRepo(repo,findings,branch);
        log(`  ↳ ${findings.length} finding(s) in ${repo.name}`,'w');
      }
      await sleep(50);
    }

    setP(100,'done.');
    updateSummary();
    if(document.getElementById('repo-list').children.length===0){
      document.getElementById('clean-state').style.display='block';
    }

  }catch(err){
    showErr(err.message);
    log('error: '+err.message,'e');
  }finally{
    btn.disabled=false;btn.textContent='RUN →';
  }
}

function updateSummary(){
  document.getElementById('stat-repos').textContent=stats.repos;
  document.getElementById('stat-crit').textContent=stats.crit;
  document.getElementById('stat-high').textContent=stats.high;
  document.getElementById('stat-files').textContent=stats.files;
  const strip=document.getElementById('risk-strip');
  const title=document.getElementById('rs-title');
  const sub=document.getElementById('rs-sub');
  if(stats.crit>0){
    strip.className='risk-strip critical';
    document.querySelector('.rs-icon').textContent='🚨';
    title.textContent='critical risk detected';
    sub.textContent='sensitive credentials are publicly exposed. rotate all affected keys immediately.';
  }else if(stats.high>0){
    strip.className='risk-strip high';
    document.querySelector('.rs-icon').textContent='⚠';
    title.textContent='high risk — review required';
    sub.textContent='potentially sensitive data found. review findings and rotate credentials.';
  }else{
    strip.className='risk-strip low';
    document.querySelector('.rs-icon').textContent='✓';
    title.textContent='no critical secrets found';
    sub.textContent='low risk. maintain good security hygiene going forward.';
  }
  document.getElementById('summary-section').style.display='block';
}

function renderRepo(repo,findings,branch){
  const list=document.getElementById('repo-list');
  const critN=findings.filter(f=>f.sev==='critical').length;
  const highN=findings.filter(f=>f.sev==='high').length;
  const block=document.createElement('div');
  block.className='repo-block'+(critN?' has-crit':(highN?' has-high':''));

  const badges=[
    critN?`<span class="rbadge cr">${critN} critical</span>`:'',
    highN?`<span class="rbadge hi">${highN} high</span>`:'',
    `<span class="rbadge cnt">${findings.length} total</span>`,
  ].join('');

  block.innerHTML=`
    <div class="repo-toggle" onclick="toggleRepo(this)">
      <div class="repo-toggle-left">
        <div class="repo-nm">
          <span class="slash">/</span>${repo.name}
        </div>
        <div class="repo-meta">${repo.description?repo.description.slice(0,80)+'…':'no description'} &nbsp;·&nbsp; ★${repo.stargazers_count}</div>
      </div>
      <div class="repo-badges">${badges}<span class="repo-arrow">▶</span></div>
    </div>
    <div class="repo-findings">
      ${findings.map(f=>`
      <div class="finding-item">
        <div class="fi-left">
          <div class="fi-type">
            <span class="fi-dot ${f.sev}"></span>
            ${f.type}
          </div>
          <span class="fi-sev">${f.sev}</span>
        </div>
        <div class="fi-right">
          <div class="fi-path">📄 <a href="${f.url||'#'}" target="_blank" rel="noopener">${f.file}</a></div>
          <div class="fi-match${f.isFile?' filetype':''}">${f.isFile?'sensitive file type exposed in public repository':f.match}</div>
        </div>
      </div>`).join('')}
    </div>`;

  list.appendChild(block);
  document.getElementById('results-section').style.display='block';
}

function toggleRepo(toggle){
  const findings=toggle.nextElementSibling;
  const arrow=toggle.querySelector('.repo-arrow');
  const open=findings.classList.contains('open');
  findings.classList.toggle('open',!open);
  arrow.classList.toggle('open',!open);
}

document.getElementById('username').addEventListener('keydown',e=>{
  if(e.key==='Enter')startScan();
});