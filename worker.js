// @ts-nocheck
const PROJECT = "nexzora-10x";
const ADMIN_EMAIL = "nexzoratecnology@gmail.com";
const ROUND_SECONDS = 50, ADMIN_SELECTION_SECONDS = 10, WINNER_SECONDS = 10, HOUSE_COUNT = 13;
const DB = `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents`;
let tokenCache = null;

function json(data, status=200) {
  return new Response(JSON.stringify(data), {status, headers: {"content-type":"application/json; charset=utf-8","access-control-allow-origin":"*","access-control-allow-headers":"authorization,content-type","access-control-allow-methods":"GET,POST,OPTIONS"}});
}
function err(message,status=400) { return json({error:message},status); }
function b64u(input) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  let s=""; for (const b of bytes) s+=String.fromCharCode(b);
  return btoa(s).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
}
function fromB64u(s) {
  s=s.replace(/-/g,"+").replace(/_/g,"/");
  while(s.length%4)s+="=";
  return Uint8Array.from(atob(s),c=>c.charCodeAt(0));
}
function pemBytes(pem) {
  return Uint8Array.from(atob(pem.replace(/-----[^-]+-----/g,"").replace(/\\n/g,"").replace(/\s/g,"")),c=>c.charCodeAt(0));
}
async function googleAccess(env) {
  if(tokenCache && tokenCache.exp>Date.now()+60000) return tokenCache.token;
  const sa=JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
  const now=Math.floor(Date.now()/1000);
  const head=b64u(JSON.stringify({alg:"RS256",typ:"JWT"}));
  const claim=b64u(JSON.stringify({iss:sa.client_email,scope:"https://www.googleapis.com/auth/datastore",aud:"https://oauth2.googleapis.com/token",iat:now,exp:now+3600}));
  const unsigned=head+"."+claim;
  const key=await crypto.subtle.importKey("pkcs8",pemBytes(sa.private_key),{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["sign"]);
  const sig=await crypto.subtle.sign("RSASSA-PKCS1-v1_5",key,new TextEncoder().encode(unsigned));
  const assertion=unsigned+"."+b64u(new Uint8Array(sig));
  const res=await fetch("https://oauth2.googleapis.com/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({grant_type:"urn:ietf:params:oauth:grant-type:jwt-bearer",assertion})});
  const data=await res.json(); if(!res.ok) throw new Error(data.error_description||"Google access token failed");
  tokenCache={token:data.access_token,exp:Date.now()+data.expires_in*1000}; return data.access_token;
}
async function verifyIdToken(request) {
  const h=request.headers.get("authorization")||"";
  if(!h.startsWith("Bearer ")) throw new Error("Login required");
  const token=h.slice(7), parts=token.split(".");
  if(parts.length!==3) throw new Error("Invalid login token");
  const header=JSON.parse(new TextDecoder().decode(fromB64u(parts[0])));
  const payload=JSON.parse(new TextDecoder().decode(fromB64u(parts[1])));
  const now=Math.floor(Date.now()/1000);
  if(header.alg!=="RS256" || payload.aud!==PROJECT || payload.iss!==`https://securetoken.google.com/${PROJECT}` || !payload.sub || payload.exp<now || payload.iat>now+60) throw new Error("Login token expired or invalid");
  const certRes=await fetch("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com");
  const jwks=await certRes.json(), jwk=(jwks.keys||[]).find(k=>k.kid===header.kid); if(!jwk) throw new Error("Login certificate unavailable");
  const key=await crypto.subtle.importKey("jwk",jwk,{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["verify"]);
  const ok=await crypto.subtle.verify("RSASSA-PKCS1-v1_5",key,fromB64u(parts[2]),new TextEncoder().encode(parts[0]+"."+parts[1]));
  if(!ok) throw new Error("Login token signature invalid");
  return {uid:payload.sub,email:(payload.email||"").toLowerCase(),email_verified:payload.email_verified===true,admin:payload.admin===true};
}
function val(v) {
  if(!v || typeof v!=="object") return null;
  if("stringValue" in v)return v.stringValue;
  if("integerValue" in v)return Number(v.integerValue);
  if("doubleValue" in v)return v.doubleValue;
  if("booleanValue" in v)return v.booleanValue;
  if("nullValue" in v)return null;
  if("timestampValue" in v)return v.timestampValue;
  if("arrayValue" in v)return (v.arrayValue.values||[]).map(val);
  if("mapValue" in v)return obj(v.mapValue.fields||{});
  return null;
}
function obj(fields={}) { const out={}; for(const [k,v] of Object.entries(fields))out[k]=val(v); return out; }
function fv(v) {
  if(v===null)return {nullValue:null};
  if(typeof v==="string")return /^\\d{4}-\\d{2}-\\d{2}T/.test(v)?{timestampValue:v}:{stringValue:v};
  if(typeof v==="boolean")return {booleanValue:v};
  if(typeof v==="number")return Number.isInteger(v)?{integerValue:String(v)}:{doubleValue:v};
  if(Array.isArray(v))return {arrayValue:{values:v.map(fv)}};
  if(typeof v==="object")return {mapValue:{fields:Object.fromEntries(Object.entries(v).map(([k,x])=>[k,fv(x)]))}};
  return {nullValue:null};
}
function fields(data) { return Object.fromEntries(Object.entries(data).map(([k,v])=>[k,fv(v)])); }
/** @typedef {{name:string, updateTime:string, data:Object<string, any>}} FirestoreDoc */
/** @returns {Promise<FirestoreDoc|null>} */
async function getDoc(access,path) {
  const r=await fetch(DB+"/"+path,{headers:{authorization:"Bearer "+access}});
  if(r.status===404)return null;
  const d=await r.json(); if(!r.ok)throw new Error(d.error?.message||"Firestore read failed");
  return {name:d.name,updateTime:d.updateTime,data:obj(d.fields||{})};
}
async function commit(access,writes) {
  const r=await fetch(DB+":commit",{method:"POST",headers:{authorization:"Bearer "+access,"content-type":"application/json"},body:JSON.stringify({writes})});
  const d=await r.json(); if(!r.ok)throw new Error(d.error?.message||"Firestore transaction failed"); return d;
}
/** @returns {any} */
function updateWrite(path,data,updateTime) {
  return {update:{name:`projects/${PROJECT}/databases/(default)/documents/${path}`,fields:fields(data)},currentDocument:{updateTime}};
}
/** @returns {any} */
function createWrite(path,data) {
  return {update:{name:`projects/${PROJECT}/databases/(default)/documents/${path}`,fields:fields(data)},currentDocument:{exists:false}};
}
function mask(data) { return Object.keys(data).join("&updateMask.fieldPaths="); }
function code(n){return "NX-"+String(n).padStart(6,"0");}
async function requireAdmin(user) {
  if(user.email!==ADMIN_EMAIL || !user.email_verified) throw new Error("Verified business admin email required");
}
async function route(request,env) {
  if(request.method==="OPTIONS")return json({});
  const url=new URL(request.url);
  if(request.method==="GET" && url.pathname==="/health")return json({ok:true,service:"VRITRA 10X API"});
  if(request.method==="GET" && url.pathname==="/firebase-check"){
    try {
      const access = await googleAccess(env);
      const round = await getDoc(access,"game/current");
      return json({ok:true,firebase:"connected",round:round?.data||"Round not created"});
    } catch(e) {
      return json({ok:false,error:e.message||"Firebase connection failed"},500);
    }
  }
  if(request.method!=="POST")return err("Use POST",405);
  let user;
  try{user=await verifyIdToken(request);}catch(e){return err(e.message,401);}
  let body={};try{body=await request.json();}catch{return err("Invalid JSON");}
  try {
    const access=await googleAccess(env);
    if(url.pathname==="/bootstrapAdmin"){await requireAdmin(user);return json({success:true,admin:true});}
    if(url.pathname==="/getRoundState"){
      const path="game/current"; let snap=await getDoc(access,path); const now=Date.now();
      if(!snap){
        const data={roundNumber:1,roundId:code(1),phase:"betting",startsAt:now,endsAt:now+ROUND_SECONDS*1000,selectionStartsAt:null,selectionEndsAt:null,winnerIndex:null,winnerSelectedAt:null,winnerAt:null,winnerUntil:null};
        let initError="";
        try{await commit(access,[createWrite(path,data)]);}catch(e){initError=e?.message||String(e);}
        snap=await getDoc(access,path);
        if(!snap) throw new Error("Could not initialize game/current in Firestore. Firestore write error: "+(initError||"No document created"));
      }
      let d=snap.data;
      if(d.phase==="betting"&&now>=d.endsAt){const n={...d,phase:"admin_required",selectionStartsAt:now,selectionEndsAt:now+ADMIN_SELECTION_SECONDS*1000};await commit(access,[updateWrite(path,n,snap.updateTime)]);d=n;}
      else if((d.phase==="selection"||d.phase==="admin_required")&&d.winnerIndex!==null){const n={...d,phase:"winner",winnerAt:now,winnerUntil:now+WINNER_SECONDS*1000};await commit(access,[updateWrite(path,n,snap.updateTime),createWrite("roundResults/"+d.roundId,{roundId:d.roundId,roundNumber:d.roundNumber,winnerIndex:d.winnerIndex,winnerAt:now,winnerSelectedBy:d.winnerSelectedBy||null})]);d=n;}
      else if(d.phase==="winner"&&now>=d.winnerUntil){const nnum=Number(d.roundNumber||1)+1;const n={roundNumber:nnum,roundId:code(nnum),phase:"betting",startsAt:now,endsAt:now+ROUND_SECONDS*1000,selectionStartsAt:null,selectionEndsAt:null,winnerIndex:null,winnerSelectedAt:null,winnerAt:null,winnerUntil:null};await commit(access,[updateWrite(path,n,snap.updateTime)]);d=n;}
      return json(d);
    }
    if(url.pathname==="/placeBets"){
      const bets=body.bets, requestId=String(body.requestId||"");
      if(!Array.isArray(bets)||!bets.length||bets.length>13||!/^[A-Za-z0-9_-]{12,80}$/.test(requestId))return err("Invalid bet request");
      const seen=new Set(),normalized=[];
      for(const b of bets){const h=Number(b.houseIndex),a=Number(b.amount);if(!Number.isInteger(h)||h<0||h>=13||!Number.isSafeInteger(a)||a<20||a>10000||seen.has(h))return err("Invalid house or bet amount");seen.add(h);normalized.push({houseIndex:h,amount:a});}
      const total=normalized.reduce((s,x)=>s+x.amount,0);if(total>130000)return err("Total bet too high");
      const round=await getDoc(access,"game/current"),wallet=await getDoc(access,"users/"+user.uid);
      if(!round||round.data.phase!=="betting"||Date.now()>=round.data.endsAt)return err("Betting is closed",409);
      if(!wallet)return err("Player wallet is not ready",409);
      const betPath="roundBets/"+round.data.roundId+"_"+user.uid,bet=await getDoc(access,betPath);
      if(bet)return json({alreadyPlaced:true,total:bet.data.total});
      const coins=Number(wallet.data.coins||0);if(!Number.isSafeInteger(coins)||coins<total)return err("Not enough Coins",409);
      const tx=[updateWrite("game/current",round.data,round.updateTime),updateWrite("users/"+user.uid,{...wallet.data,coins:coins-total},wallet.updateTime),createWrite(betPath,{uid:user.uid,roundId:round.data.roundId,roundNumber:round.data.roundNumber,requestId,bets:normalized,total,createdAt:new Date().toISOString()}),createWrite("coinTransactions/bet_"+round.data.roundId+"_"+user.uid,{uid:user.uid,type:"bet",amount:-total,balanceAfter:coins-total,roundId:round.data.roundId,requestId,createdAt:new Date().toISOString()})];
      try{await commit(access,tx);}catch(e){return err(e.message,409);}
      return json({alreadyPlaced:false,total,balance:coins-total,roundId:round.data.roundId});
    }
    if(url.pathname==="/claimRoundReward"){
      const roundId=String(body.roundId||"");if(!/^NX-[0-9]{6}$/.test(roundId))return err("Invalid round ID");
      const result=await getDoc(access,"roundResults/"+roundId),bet=await getDoc(access,"roundBets/"+roundId+"_"+user.uid),wallet=await getDoc(access,"users/"+user.uid),claim=await getDoc(access,"roundClaims/"+roundId+"_"+user.uid);
      if(claim)return json({alreadyClaimed:true,reward:claim.data.reward||0});
      if(!result||!wallet)return err("Round result or wallet unavailable",409);
      const stake=bet?(bet.data.bets||[]).filter(x=>x.houseIndex===result.data.winnerIndex).reduce((s,x)=>s+x.amount,0):0;
      const reward=stake*10,coins=Number(wallet.data.coins||0);
      /** @type {any[]} */ const writes=[createWrite("roundClaims/"+roundId+"_"+user.uid,{uid:user.uid,roundId,reward,winningStake:stake,winnerIndex:result.data.winnerIndex,createdAt:new Date().toISOString()})];
      if(reward>0){writes.push(updateWrite("users/"+user.uid,{...wallet.data,coins:coins+reward},wallet.updateTime));writes.push(createWrite("coinTransactions/win_"+roundId+"_"+user.uid,{uid:user.uid,type:"win",amount:reward,balanceAfter:coins+reward,roundId,winnerIndex:result.data.winnerIndex,createdAt:new Date().toISOString()}));}
      try{await commit(access,writes);}catch(e){const again=await getDoc(access,"roundClaims/"+roundId+"_"+user.uid);if(again)return json({alreadyClaimed:true,reward:again.data.reward||0});return err(e.message,409);}
      return json({alreadyClaimed:false,reward,balance:coins+reward,winningStake:stake});
    }
    if(url.pathname==="/adminRoundBets"){
      await requireAdmin(user);
      const current=await getDoc(access,"game/current");
      if(!current)return err("Current round unavailable",409);
      const requestedRoundId=String(body.roundId||"");
      if(requestedRoundId&&!/^NX-[0-9]{6}$/.test(requestedRoundId))return err("Invalid round ID");
      const targetRoundId=requestedRoundId||current.data.roundId;
      const totals=Array.from({length:HOUSE_COUNT},(_,houseIndex)=>({houseIndex,total:0,players:0}));
      const byPlayer=new Map();
      let pageToken="",scanned=0;
      do{
        const qs=new URLSearchParams({pageSize:"500"});
        if(pageToken)qs.set("pageToken",pageToken);
        const response=await fetch(DB+"/roundBets?"+qs.toString(),{headers:{authorization:"Bearer "+access}});
        const data=await response.json();
        if(!response.ok)return err(data.error?.message||"Could not load round bets",502);
        for(const doc of data.documents||[]){
          const bet=obj(doc.fields||{});
          if(bet.roundId!==targetRoundId)continue;
          scanned++;
          const uid=String(bet.uid||"");
          if(uid&&!byPlayer.has(uid))byPlayer.set(uid,{uid,total:0,bets:[],createdAt:bet.createdAt||null});
          const player=uid?byPlayer.get(uid):null;
          for(const item of bet.bets||[]){
            const h=Number(item.houseIndex),amount=Number(item.amount);
            if(Number.isInteger(h)&&h>=0&&h<HOUSE_COUNT&&Number.isSafeInteger(amount)&&amount>0){
              totals[h].total+=amount;totals[h].players++;
              if(player){player.total+=amount;player.bets.push({houseIndex:h,amount});}
            }
          }
        }
        pageToken=data.nextPageToken||"";
      }while(pageToken&&scanned<5000);
      const playerBets=await Promise.all([...byPlayer.values()].slice(0,100).map(async p=>{
        try{const profile=await getDoc(access,"users/"+p.uid);p.displayName=String(profile?.data?.displayName||profile?.data?.name||"Player");}
        catch{p.displayName="Player";}
        return p;
      }));
      return json({roundId:targetRoundId,phase:targetRoundId===current.data.roundId?current.data.phase:"completed",playerCount:byPlayer.size,betSlips:scanned,totals,playerBets,limited:!!pageToken||byPlayer.size>100});
    }
    if(url.pathname==="/adminRoundHistory"){
      await requireAdmin(user);
      const results=[];
      let resultToken="",resultScanned=0;
      do{
        const qs=new URLSearchParams({pageSize:"500"});
        if(resultToken)qs.set("pageToken",resultToken);
        const response=await fetch(DB+"/roundResults?"+qs.toString(),{headers:{authorization:"Bearer "+access}});
        const data=await response.json();
        if(!response.ok)return err(data.error?.message||"Could not load round history",502);
        for(const doc of data.documents||[]){
          const item=obj(doc.fields||{});
          if(/^NX-[0-9]{6}$/.test(String(item.roundId||""))&&Number.isInteger(Number(item.roundNumber)))results.push(item);
        }
        resultScanned+=(data.documents||[]).length;
        resultToken=data.nextPageToken||"";
      }while(resultToken&&resultScanned<5000);
      const byRound=new Map(results.map(item=>[item.roundId,{...item,players:0,totalCoins:0,totals:Array.from({length:HOUSE_COUNT},(_,houseIndex)=>({houseIndex,total:0,players:0}))}]));
      let betToken="",betScanned=0;
      do{
        const qs=new URLSearchParams({pageSize:"500"});
        if(betToken)qs.set("pageToken",betToken);
        const response=await fetch(DB+"/roundBets?"+qs.toString(),{headers:{authorization:"Bearer "+access}});
        const data=await response.json();
        if(!response.ok)return err(data.error?.message||"Could not load round history bets",502);
        for(const doc of data.documents||[]){
          const bet=obj(doc.fields||{}),summary=byRound.get(bet.roundId);
          if(!summary)continue;
          summary.players++;
          for(const item of bet.bets||[]){
            const houseIndex=Number(item.houseIndex),amount=Number(item.amount);
            if(Number.isInteger(houseIndex)&&houseIndex>=0&&houseIndex<HOUSE_COUNT&&Number.isSafeInteger(amount)&&amount>0){
              summary.totals[houseIndex].total+=amount;
              summary.totals[houseIndex].players++;
              summary.totalCoins+=amount;
            }
          }
        }
        betScanned+=(data.documents||[]).length;
        betToken=data.nextPageToken||"";
      }while(betToken&&betScanned<5000);
      const rounds=[...byRound.values()].sort((a,b)=>Number(b.roundNumber)-Number(a.roundNumber)).slice(0,30);
      return json({rounds,limited:!!(resultToken||betToken)});
    }
    if(url.pathname==="/adminPlayerHistory"){
      await requireAdmin(user);
      const players=new Map();
      let pageToken="",scanned=0;
      do{
        const qs=new URLSearchParams({pageSize:"500"});
        if(pageToken)qs.set("pageToken",pageToken);
        const response=await fetch(DB+"/roundBets?"+qs.toString(),{headers:{authorization:"Bearer "+access}});
        const data=await response.json();
        if(!response.ok)return err(data.error?.message||"Could not load player bets",502);
        for(const doc of data.documents||[]){
          const bet=obj(doc.fields||{}),uid=String(bet.uid||"");
          if(!uid)continue;
          if(!players.has(uid))players.set(uid,{uid,totalCoins:0,totalBetSlips:0,totalReward:0,wins:0,bets:[]});
          const p=players.get(uid);p.totalBetSlips++;
          for(const item of bet.bets||[]){
            const houseIndex=Number(item.houseIndex),amount=Number(item.amount);
            if(Number.isInteger(houseIndex)&&houseIndex>=0&&houseIndex<HOUSE_COUNT&&Number.isSafeInteger(amount)&&amount>0){
              p.totalCoins+=amount;
              p.bets.push({roundId:String(bet.roundId||""),roundNumber:Number(bet.roundNumber||0),houseIndex,amount,createdAt:bet.createdAt||null});
            }
          }
        }
        scanned+=(data.documents||[]).length;pageToken=data.nextPageToken||"";
      }while(pageToken&&scanned<5000);
      let claimToken="",claimScanned=0;
      do{
        const qs=new URLSearchParams({pageSize:"500"});
        if(claimToken)qs.set("pageToken",claimToken);
        const response=await fetch(DB+"/roundClaims?"+qs.toString(),{headers:{authorization:"Bearer "+access}});
        const data=await response.json();
        if(!response.ok)return err(data.error?.message||"Could not load player rewards",502);
        for(const doc of data.documents||[]){
          const claim=obj(doc.fields||{}),p=players.get(String(claim.uid||""));
          if(p&&Number(claim.reward||0)>0){p.totalReward+=Number(claim.reward||0);p.wins++;}
        }
        claimScanned+=(data.documents||[]).length;claimToken=data.nextPageToken||"";
      }while(claimToken&&claimScanned<5000);
      const ranked=[...players.values()].sort((a,b)=>b.totalCoins-a.totalCoins).slice(0,100);
      const profiles=await Promise.all(ranked.map(async p=>{
        try{const snap=await getDoc(access,"users/"+p.uid);p.displayName=String(snap?.data?.displayName||"Player");}
        catch{p.displayName="Player";}
        p.bets.sort((a,b)=>b.roundNumber-a.roundNumber);
        p.bets=p.bets.slice(0,30);
        return p;
      }));
      return json({players:profiles,totalPlayers:players.size,limited:!!(pageToken||claimToken),historyLimited:profiles.length<players.size});
    }
    if(url.pathname==="/adminSetWinningHouse"){
      await requireAdmin(user);const h=Number(body.houseIndex);if(!Number.isInteger(h)||h<0||h>=13)return err("Choose a valid house");
      const round=await getDoc(access,"game/current");if(!round||round.data.phase!=="admin_required"||round.data.winnerIndex!==null)return err("Winner can only be selected once after betting closes",409);
      const n={...round.data,winnerIndex:h,winnerSelectedBy:user.uid,winnerSelectedAt:new Date().toISOString()};
      await commit(access,[updateWrite("game/current",n,round.updateTime)]);return json({success:true,roundId:round.data.roundId,winnerIndex:h});
    }
    if(url.pathname==="/adminAdjustCoins"){
      await requireAdmin(user);const uid=String(body.uid||""),amount=Number(body.amount),requestId=String(body.requestId||"");
      if(!uid||!Number.isSafeInteger(amount)||amount<=0||amount>10000||!/^coinreq_[A-Za-z0-9_-]{12,80}$/.test(requestId))return err("Invalid coin request");
      const id=requestId.slice(8),req=await getDoc(access,"coinRequests/"+id),wallet=await getDoc(access,"users/"+uid),ledger=await getDoc(access,"coinTransactions/admin_"+requestId);
      if(!req||req.data.uid!==uid||req.data.amount!==amount)return err("Coin request details do not match",409);
      if(ledger)return json({alreadyProcessed:true});
      if(req.data.status!=="pending"||!wallet)return err("Request already processed or player missing",409);
      const balance=Number(wallet.data.coins||0)+amount;if(!Number.isSafeInteger(balance))return err("Balance invalid");
      const writes=[updateWrite("users/"+uid,{...wallet.data,coins:balance},wallet.updateTime),updateWrite("coinRequests/"+id,{...req.data,status:"approved",approvedAt:new Date().toISOString(),approvedBy:user.uid},req.updateTime),createWrite("coinTransactions/admin_"+requestId,{uid,adminUid:user.uid,type:"admin_adjustment",amount,balanceAfter:balance,requestId,createdAt:new Date().toISOString()})];
      try{await commit(access,writes);}catch(e){const l=await getDoc(access,"coinTransactions/admin_"+requestId);if(l)return json({alreadyProcessed:true});return err(e.message,409);}
      return json({alreadyProcessed:false,balance});
    }
    return err("Unknown endpoint",404);
  } catch(e) { return err(e.message||"Server error",500); }
}
export default {fetch:route};
