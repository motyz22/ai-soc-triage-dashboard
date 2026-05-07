import httpx
import json
import http.server
import webbrowser
import threading
import requests
import os

# =========================
# OPENAI API KEY
# =========================
# Windows:
# setx OPENAI_API_KEY "your-api-key"
#
# Linux/macOS:
# export OPENAI_API_KEY="your-api-key"

API_KEY = "your-openai-key-here"  # Replace with your key
if not API_KEY:
    raise Exception("OPENAI_API_KEY environment variable not set")

# =========================
# SAMPLE ALERTS
# =========================

ALERTS = [
    {
        "id": 1,
        "source_ip": "192.168.1.105",
        "dest_ip": "10.0.0.1",
        "event": "Multiple failed SSH login attempts - 47 failures in 60 seconds",
        "severity": "Critical",
        "category": "Brute Force"
    },
    {
        "id": 2,
        "source_ip": "10.0.0.55",
        "dest_ip": "8.8.8.8",
        "event": "Unusual outbound DNS queries with long subdomain strings",
        "severity": "Medium",
        "category": "DNS Tunneling"
    },
    {
        "id": 3,
        "source_ip": "192.168.2.30",
        "dest_ip": "185.220.101.45",
        "event": "Connection to known Tor exit node",
        "severity": "High",
        "category": "Suspicious Traffic"
    },
    {
        "id": 4,
        "source_ip": "10.0.1.12",
        "dest_ip": "10.0.0.5",
        "event": "Port scan detected - 1024 ports in 10 seconds",
        "severity": "Medium",
        "category": "Reconnaissance"
    },
    {
        "id": 5,
        "source_ip": "192.168.1.200",
        "dest_ip": "203.0.113.50",
        "event": "Large data transfer to external IP - 2.3GB in 5 minutes",
        "severity": "Critical",
        "category": "Data Exfiltration"
    },
    {
        "id": 6,
        "source_ip": "10.0.0.88",
        "dest_ip": "10.0.0.1",
        "event": "Admin login outside business hours from new device",
        "severity": "Medium",
        "category": "Anomalous Login"
    },
    {
        "id": 7,
        "source_ip": "192.168.3.15",
        "dest_ip": "10.0.0.20",
        "event": "Ransomware signature detected in file write operations",
        "severity": "Critical",
        "category": "Malware"
    },
    {
        "id": 8,
        "source_ip": "10.0.2.44",
        "dest_ip": "172.16.0.5",
        "event": "Repeated access to sensitive HR database outside hours",
        "severity": "Low",
        "category": "Insider Threat"
    },
    {
        "id": 9,
        "source_ip": "192.168.1.77",
        "dest_ip": "10.0.0.1",
        "event": "Multiple auth failures then success - credential stuffing",
        "severity": "High",
        "category": "Account Takeover"
    },
    {
        "id": 10,
        "source_ip": "10.0.0.99",
        "dest_ip": "192.168.5.10",
        "event": "Lateral movement - SMB connections to 12 hosts in 3 minutes",
        "severity": "Critical",
        "category": "Lateral Movement"
    },
]

# =========================
# OPENAI ANALYSIS FUNCTION
# =========================

def analyze_alerts():

    alerts_text = "\n".join([
        f"Alert {a['id']}: [{a['severity']}] "
        f"{a['category']} - {a['event']} | "
        f"{a['source_ip']} -> {a['dest_ip']}"
        for a in ALERTS
    ])

    prompt = f"""
You are a senior SOC analyst.

Analyze the following security alerts.

Return ONLY valid JSON.

Use EXACTLY this JSON structure:

{{
  "overall_risk": "Critical|High|Medium|Low",
  "executive_summary": "2-3 sentence SOC summary",
  "priority_order": [1,2,3],
  "alerts": {{
    "1": {{
      "priority": "P1|P2|P3|P4",
      "verdict": "True Positive|Investigate|Low Priority",
      "summary": "short SOC summary",
      "action": "recommended action",
      "mitre_tactic": "MITRE ATT&CK tactic"
    }}
  }},
  "recommendations": [
    "recommendation 1",
    "recommendation 2",
    "recommendation 3"
  ]
}}

IMPORTANT:
- Return ONLY JSON
- No markdown
- No explanations
- Every alert ID must exist inside alerts object
- priority_order must contain alert IDs sorted by severity and threat impact

Alerts:
{alerts_text}
"""

    response = requests.post(
        "https://api.openai.com/v1/chat/completions",
        headers={
            "Authorization": f"Bearer {API_KEY}",
            "Content-Type": "application/json"
        },
        json={
            "model": "gpt-4o-mini",
            "messages": [
                {
                    "role": "system",
                    "content": "You are an expert SOC analyst that returns only valid JSON."
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            "temperature": 0.2,
            "max_tokens": 2000
        },
        timeout=60
    )

    print("\n===== OPENAI RESPONSE =====")
    print(response.status_code)
    print(response.text)
    print("===========================\n")

    response.raise_for_status()

    result = response.json()

    content = result["choices"][0]["message"]["content"]

    json.loads(content)

    return content    

    alerts_text = "\n".join([
        f"Alert {a['id']}: [{a['severity']}] "
        f"{a['category']} - {a['event']} | "
        f"{a['source_ip']} -> {a['dest_ip']}"
        for a in ALERTS
    ])

    prompt = f"""
You are a senior SOC analyst.

Analyze these security alerts and respond ONLY with valid JSON.

Required JSON format:
{{
  "overall_risk": "Critical|High|Medium|Low",
  "executive_summary": "2-3 sentence summary",
  "priority_order": [list of alert IDs by priority],
  "alerts": {{
    "1": {{
      "priority": "P1|P2|P3|P4",
      "verdict": "True Positive|Investigate|Low Priority",
      "summary": "one sentence",
      "action": "immediate action",
      "mitre_tactic": "tactic name"
    }}
  }},
  "recommendations": ["rec1", "rec2", "rec3"]
}}

IMPORTANT:
- Return ONLY valid JSON
- No markdown
- No ```json
- No explanations
- No extra text

Alerts:
{alerts_text}
"""
    with httpx.Client(trust_env=False) as client:
        response = client.post(
            "https://api.openai.com/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {API_KEY}",
                "Content-Type": "application/json"
            },
            json={
            "model": "gpt-4.1-mini",
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are an expert SOC analyst. "
                        "Return only valid JSON."
                    )
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            "temperature": 0.2,
            "max_tokens": 2000
        },
        timeout=60
    )

    response.raise_for_status()

    result = response.json()

    content = result["choices"][0]["message"]["content"]

    # Validate JSON before returning
    json.loads(content)

    return content

# =========================
# HTTP SERVER
# =========================

class Handler(http.server.BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        pass

    def do_GET(self):

        if self.path == "/":

            self.send_response(200)
            self.send_header("Content-type", "text/html")
            self.end_headers()

            alerts_json = json.dumps(ALERTS)

            html = HTML_TEMPLATE.replace(
                "__ALERTS__",
                alerts_json
            )

            self.wfile.write(html.encode())

    def do_POST(self):

        if self.path == "/analyze":

            self.send_response(200)
            self.send_header(
                "Content-type",
                "application/json"
            )

            self.send_header(
                "Access-Control-Allow-Origin",
                "http://localhost:5000"
            )

            self.end_headers()

            try:

                result = analyze_alerts()

                self.wfile.write(result.encode())

            except Exception as e:

                import traceback

                print("\n========== ERROR ==========")
                traceback.print_exc()
                print("===========================\n")

                error_response = {
                "error": str(e)
                }

                self.wfile.write(
                json.dumps(error_response).encode()
                )

# =========================
# HTML UI
# =========================

HTML_TEMPLATE = r"""
<!DOCTYPE html>
<html lang="en">

<head>

<meta charset="UTF-8">

<title>AI SOC Triage Dashboard</title>

<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap" rel="stylesheet">

<style>

:root{
--bg:#080c10;
--surface:#0d1117;
--surface2:#161b22;
--border:#21262d;
--accent:#00ff88;
--accent2:#00bfff;
--critical:#ff3366;
--high:#ff8c00;
--medium:#ffd700;
--low:#00ff88;
--text:#c9d1d9;
--dim:#6e7681;
--mono:'Share Tech Mono',monospace;
--sans:'Rajdhani',sans-serif
}

*{
margin:0;
padding:0;
box-sizing:border-box
}

body{
background:var(--bg);
color:var(--text);
font-family:var(--sans);
min-height:100vh;
background-image:
radial-gradient(
ellipse at 20% 0%,
rgba(0,255,136,.04) 0%,
transparent 50%
),
radial-gradient(
ellipse at 80% 100%,
rgba(0,191,255,.04) 0%,
transparent 50%
)
}

header{
border-bottom:1px solid var(--border);
padding:16px 32px;
display:flex;
align-items:center;
justify-content:space-between;
background:rgba(13,17,23,.9);
position:sticky;
top:0;
z-index:100
}

.logo-text{
font-size:18px;
font-weight:700;
letter-spacing:2px;
color:#fff;
text-transform:uppercase
}

.logo-sub{
font-family:var(--mono);
font-size:10px;
color:var(--accent);
letter-spacing:3px
}

.dot{
width:8px;
height:8px;
border-radius:50%;
background:var(--accent);
box-shadow:0 0 8px var(--accent);
animation:pulse 2s infinite;
display:inline-block;
margin-right:8px
}

@keyframes pulse{
0%,100%{opacity:1}
50%{opacity:.4}
}

.main{
max-width:1400px;
margin:0 auto;
padding:32px
}

.stats{
display:grid;
grid-template-columns:repeat(4,1fr);
gap:16px;
margin-bottom:32px
}

.stat{
background:var(--surface);
border:1px solid var(--border);
border-radius:8px;
padding:20px;
position:relative;
overflow:hidden
}

.stat::before{
content:'';
position:absolute;
top:0;
left:0;
right:0;
height:2px
}

.stat.t::before{
background:var(--accent2)
}

.stat.c::before{
background:var(--critical)
}

.stat.h::before{
background:var(--high)
}

.stat.m::before{
background:var(--medium)
}

.stat-label{
font-family:var(--mono);
font-size:11px;
color:var(--dim);
letter-spacing:2px;
text-transform:uppercase;
margin-bottom:8px
}

.stat-val{
font-size:36px;
font-weight:700
}

.grid{
display:grid;
grid-template-columns:1fr 380px;
gap:24px;
align-items:start
}

.panel{
background:var(--surface);
border:1px solid var(--border);
border-radius:8px;
overflow:hidden
}

.ph{
padding:16px 20px;
border-bottom:1px solid var(--border);
background:var(--surface2);
display:flex;
align-items:center;
justify-content:space-between
}

.pt{
font-family:var(--mono);
font-size:12px;
letter-spacing:2px;
text-transform:uppercase;
color:var(--dim)
}

.ac{
font-family:var(--mono);
font-size:11px;
background:rgba(0,191,255,.1);
border:1px solid rgba(0,191,255,.2);
color:var(--accent2);
padding:2px 8px;
border-radius:4px
}

.alist{
padding:12px;
display:flex;
flex-direction:column;
gap:8px;
max-height:600px;
overflow-y:auto
}

.aitem{
background:var(--bg);
border:1px solid var(--border);
border-radius:6px;
padding:14px 16px;
border-left:3px solid transparent
}

.aitem[data-sev="Critical"]{
border-left-color:var(--critical)
}

.aitem[data-sev="High"]{
border-left-color:var(--high)
}

.aitem[data-sev="Medium"]{
border-left-color:var(--medium)
}

.aitem[data-sev="Low"]{
border-left-color:var(--low)
}

.atop{
display:flex;
align-items:center;
justify-content:space-between;
margin-bottom:6px
}

.acat{
font-size:13px;
font-weight:600;
color:#fff
}

.badge{
font-family:var(--mono);
font-size:10px;
padding:2px 8px;
border-radius:3px;
letter-spacing:1px
}

.bC{
background:rgba(255,51,102,.15);
color:var(--critical)
}

.bH{
background:rgba(255,140,0,.15);
color:var(--high)
}

.bM{
background:rgba(255,215,0,.15);
color:var(--medium)
}

.bL{
background:rgba(0,255,136,.15);
color:var(--low)
}

.aev{
font-size:12px;
color:var(--dim);
line-height:1.4;
margin-bottom:8px
}

.aips{
display:flex;
gap:12px;
font-family:var(--mono);
font-size:11px;
color:var(--dim)
}

.ip{
color:var(--accent2)
}

.air{
margin-top:10px;
padding:10px;
background:rgba(0,255,136,.04);
border:1px solid rgba(0,255,136,.15);
border-radius:4px;
display:none
}

.air.v{
display:block
}

.abtn{
width:calc(100% - 40px);
margin:20px;
padding:14px;
background:transparent;
border:1px solid var(--accent);
color:var(--accent);
font-family:var(--mono);
font-size:13px;
letter-spacing:2px;
text-transform:uppercase;
border-radius:6px;
cursor:pointer
}

.lmsg{
font-family:var(--mono);
font-size:12px;
color:var(--accent);
padding:20px;
text-align:center;
display:none
}

.lmsg.v{
display:block
}

.rp{
padding:0 20px 20px
}

.rs{
margin-bottom:20px;
display:none
}

.rs.v{
display:block
}

.rl{
font-family:var(--mono);
font-size:10px;
color:var(--dim);
letter-spacing:2px;
text-transform:uppercase;
margin-bottom:8px
}

.risk{
font-size:28px;
font-weight:700;
font-family:var(--mono)
}

.rCritical{
color:var(--critical)
}

.rHigh{
color:var(--high)
}

.rMedium{
color:var(--medium)
}

.rLow{
color:var(--low)
}

.esum{
font-size:13px;
line-height:1.6;
padding:12px;
background:var(--bg);
border:1px solid var(--border);
border-radius:6px
}

.plist,.reclist{
display:flex;
flex-direction:column;
gap:6px
}

.pi{
display:flex;
align-items:center;
gap:10px;
padding:8px 10px;
background:var(--bg);
border:1px solid var(--border);
border-radius:4px;
font-size:12px
}

.ri{
padding:10px 12px;
background:var(--bg);
border:1px solid var(--border);
border-left:2px solid var(--accent);
border-radius:4px;
font-size:12px
}

footer{
text-align:center;
padding:24px;
font-family:var(--mono);
font-size:11px;
color:var(--dim);
border-top:1px solid var(--border);
margin-top:40px
}

</style>

</head>

<body>

<header>

<div>
<div class="logo-text">
AI SOC Triage Dashboard
</div>

<div class="logo-sub">
AI SOC
</div>
</div>

<div style="font-family:var(--mono);font-size:12px;color:var(--dim)">
<span class="dot"></span>
SYSTEM ONLINE
</div>

</header>

<div class="main">

<div class="stats">

<div class="stat t">
<div class="stat-label">Total Alerts</div>
<div class="stat-val">10</div>
</div>

<div class="stat c">
<div class="stat-label">Critical</div>
<div class="stat-val">4</div>
</div>

<div class="stat h">
<div class="stat-label">High</div>
<div class="stat-val">2</div>
</div>

<div class="stat m">
<div class="stat-label">Medium</div>
<div class="stat-val">3</div>
</div>

</div>

<div class="grid">

<div class="panel">

<div class="ph">
<span class="pt">// Active Alert Queue</span>
<span class="ac">10 ALERTS</span>
</div>

<div class="alist" id="alertList"></div>

</div>

<div>

<div class="panel">

<div class="ph">
<span class="pt">// OpenAI Analysis Engine</span>
</div>

<button class="abtn" id="analyzeBtn" onclick="analyzeAlerts()">
▶ RUN AI TRIAGE ANALYSIS
</button>

<div class="lmsg" id="loadingMsg">
⟳ Analyzing alerts with OpenAI...
</div>

<div class="rp">

<div class="rs" id="riskSec">
<div class="rl">// Overall Risk</div>
<div class="risk" id="riskVal">—</div>
</div>

<div class="rs" id="sumSec">
<div class="rl">// Executive Summary</div>
<div class="esum" id="execSum"></div>
</div>

<div class="rs" id="priSec">
<div class="rl">// Priority Order</div>
<div class="plist" id="priList"></div>
</div>

<div class="rs" id="recSec">
<div class="rl">// Recommendations</div>
<div class="reclist" id="recList"></div>
</div>

</div>

</div>

</div>

</div>

</div>

<footer>
AI SOC TRIAGE DASHBOARD — Powered by OpenAI GPT-4.1
</footer>

<script>

const ALERTS = __ALERTS__;

const SEV_BADGE = {
Critical:'bC',
High:'bH',
Medium:'bM',
Low:'bL'
};

function renderAlerts(){

const list = document.getElementById('alertList');

list.innerHTML = ALERTS.map(a => `

<div class="aitem" data-sev="${a.severity}">

<div class="atop">
<span class="acat">${a.category}</span>
<span class="badge ${SEV_BADGE[a.severity]}">${a.severity}</span>
</div>

<div class="aev">${a.event}</div>

<div class="aips">
<span><span class="ip">SRC</span> ${a.source_ip}</span>
<span><span class="ip">DST</span> ${a.dest_ip}</span>
</div>

<div class="air" id="air-${a.id}">
<div id="ap-${a.id}"></div>
<div id="as-${a.id}"></div>
<div id="aa-${a.id}"></div>
<div id="am-${a.id}"></div>
</div>

</div>

`).join('');

}

async function analyzeAlerts(){

const btn = document.getElementById('analyzeBtn');

const loading = document.getElementById('loadingMsg');

btn.disabled = true;

btn.textContent = '⟳ ANALYZING...';

loading.classList.add('v');

try {

const res = await fetch('/analyze', {
method:'POST'
});

const text = await res.text();

const data = JSON.parse(text);

renderResults(data);

btn.textContent='✓ COMPLETE — RUN AGAIN';

btn.disabled=false;

loading.classList.remove('v');

}

catch(e){

console.error(e);

loading.classList.remove('v');

btn.textContent='✗ ERROR';

btn.disabled=false;

}

}

function show(id){
document.getElementById(id).classList.add('v')
}

function renderResults(data){

const rv = document.getElementById('riskVal');

rv.textContent = data.overall_risk;

rv.className = `risk r${data.overall_risk}`;

show('riskSec');

document.getElementById('execSum').textContent =
data.executive_summary;

show('sumSec');

const pl = document.getElementById('priList');

pl.innerHTML = '';

data.priority_order.forEach((id,i)=>{

const a = ALERTS.find(x=>x.id===id);

const ai = data.alerts[id];

if(!a || !ai) return;

const d = document.createElement('div');

d.className='pi';

d.innerHTML=`
<span>#${i+1}</span>
<span class="badge ${SEV_BADGE[a.severity]}">
${ai.priority}
</span>
<span>${a.category}</span>
`;

pl.appendChild(d);

});

show('priSec');

const rl = document.getElementById('recList');

rl.innerHTML = data.recommendations
.map(r=>`<div class="ri">${r}</div>`)
.join('');

show('recSec');

Object.entries(data.alerts).forEach(([id,ai])=>{

const el = document.getElementById(`air-${id}`);

if(!el) return;

document.getElementById(`ap-${id}`).innerHTML =
`<b>${ai.priority}</b> — ${ai.verdict}`;

document.getElementById(`as-${id}`).textContent =
ai.summary;

document.getElementById(`aa-${id}`).textContent =
`→ ${ai.action}`;

document.getElementById(`am-${id}`).textContent =
`MITRE: ${ai.mitre_tactic}`;

el.classList.add('v');

});

}

renderAlerts();

</script>

</body>
</html>
"""

# =========================
# MAIN
# =========================

if __name__ == '__main__':

    port = 5000

    server = http.server.HTTPServer(
        ('', port),
        Handler
    )

    url = f"http://localhost:{port}"

    print("\n✅ AI SOC Triage Dashboard running!")
    print(f"🌐 Opening browser at {url}")
    print("⏹ Press Ctrl+C to stop\n")

    threading.Timer(
        1,
        lambda: webbrowser.open(url)
    ).start()

    server.serve_forever()