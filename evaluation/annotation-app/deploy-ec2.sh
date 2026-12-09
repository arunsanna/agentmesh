#!/bin/bash
# Deploy Annotation App to EC2 Spot Instance
# Cost: ~$0.50/week for t3.micro spot in us-east-1

set -e

# Configuration
INSTANCE_TYPE="t3.micro"
REGION="us-east-1"
KEY_NAME="${KEY_NAME:-my-key}"  # Your SSH key name
AMI_ID="ami-0c7217cdde317cfec"  # Amazon Linux 2023 (us-east-1)
SECURITY_GROUP_NAME="annotation-app-sg"

echo "=== Deploying Annotation App to EC2 Spot ==="

# 1. Create security group (if not exists)
echo "Creating security group..."
SG_ID=$(aws ec2 describe-security-groups \
    --filters Name=group-name,Values=$SECURITY_GROUP_NAME \
    --query 'SecurityGroups[0].GroupId' --output text 2>/dev/null || echo "None")

if [ "$SG_ID" = "None" ] || [ -z "$SG_ID" ]; then
    SG_ID=$(aws ec2 create-security-group \
        --group-name $SECURITY_GROUP_NAME \
        --description "Annotation app - HTTP and SSH" \
        --query 'GroupId' --output text)

    # Allow HTTP (80) and SSH (22)
    aws ec2 authorize-security-group-ingress --group-id $SG_ID --protocol tcp --port 80 --cidr 0.0.0.0/0
    aws ec2 authorize-security-group-ingress --group-id $SG_ID --protocol tcp --port 22 --cidr 0.0.0.0/0
    echo "Created security group: $SG_ID"
else
    echo "Using existing security group: $SG_ID"
fi

# 2. Create user data script
cat > /tmp/user-data.sh << 'USERDATA'
#!/bin/bash
set -e

# Install dependencies
yum update -y
yum install -y python3 python3-pip git

# Create app directory
mkdir -p /opt/annotation-app/data
cd /opt/annotation-app

# Create the Flask app
cat > app.py << 'APPCODE'
#!/usr/bin/env python3
import json, os, sqlite3
from datetime import datetime
from flask import Flask, render_template_string, request, jsonify, redirect, url_for

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'agentmesh-annotation-2025')
DB_PATH = '/opt/annotation-app/data/annotations.db'
TASKS_PATH = '/opt/annotation-app/data/annotation_tasks.json'

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('CREATE TABLE IF NOT EXISTS annotations (id INTEGER PRIMARY KEY, task_id TEXT, annotator TEXT, label TEXT, confidence TEXT, notes TEXT, timestamp TEXT, UNIQUE(task_id, annotator))')
    c.execute('CREATE TABLE IF NOT EXISTS annotators (id INTEGER PRIMARY KEY, name TEXT UNIQUE, email TEXT, started_at TEXT, completed_at TEXT)')
    conn.commit()
    conn.close()

def load_tasks():
    if os.path.exists(TASKS_PATH):
        with open(TASKS_PATH) as f: return json.load(f)
    return {"tasks": [], "metadata": {}}

def get_completed_ids(annotator):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT task_id FROM annotations WHERE annotator = ?', (annotator,))
    ids = {r[0] for r in c.fetchall()}
    conn.close()
    return ids

INDEX = '''<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>MCP Annotation</title><style>*{box-sizing:border-box;margin:0;padding:0}body{font-family:system-ui;background:#1a1a2e;min-height:100vh;color:#e0e0e0}.container{max-width:800px;margin:0 auto;padding:2rem}h1{font-size:2rem;color:#00d4ff;margin-bottom:.5rem}.card{background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.1);border-radius:12px;padding:2rem;margin-bottom:1.5rem}input{width:100%;padding:.8rem;border:1px solid rgba(255,255,255,.2);border-radius:8px;background:rgba(0,0,0,.3);color:#fff;margin-bottom:1rem}button{background:linear-gradient(90deg,#00d4ff,#7b2cbf);color:#fff;border:none;padding:.8rem 2rem;border-radius:8px;cursor:pointer}.stats{display:flex;gap:2rem;margin-top:1rem}.stat-value{font-size:2rem;color:#00d4ff}.stat-label{color:#888;font-size:.8rem}</style></head><body><div class="container"><h1>MCP Attack Annotation</h1><p style="color:#888;margin-bottom:2rem">AgentMesh Research - Inter-Annotator Validation</p><div class="card"><h2 style="color:#00d4ff;margin-bottom:1rem">Welcome!</h2><p style="color:#aaa;margin-bottom:1rem">Classify MCP tool calls as <b>attack</b> or <b>benign</b>. ~15 min.</p><div class="stats"><div class="stat"><div class="stat-value">{{total}}</div><div class="stat-label">Tasks</div></div><div class="stat"><div class="stat-value">{{annotators}}</div><div class="stat-label">Annotators</div></div></div></div><div class="card"><form action="/start" method="POST"><input name="name" placeholder="Your Name" required><input name="email" placeholder="Email (optional)"><button>Start</button></form></div></div></body></html>'''

ANNOTATE = '''<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{num}}/{{total}}</title><style>*{box-sizing:border-box;margin:0;padding:0}body{font-family:monospace;background:#1a1a2e;min-height:100vh;color:#e0e0e0}.container{max-width:900px;margin:0 auto;padding:1.5rem}.header{display:flex;justify-content:space-between;margin-bottom:1rem}.progress{color:#00d4ff;font-weight:bold}.card{background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.1);border-radius:12px;padding:1.5rem;margin-bottom:1rem}.tool{color:#00d4ff;font-size:1.3rem;font-weight:bold;margin-bottom:1rem}.code{background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:1rem;overflow-x:auto;font-size:.9rem}.buttons{display:flex;gap:1rem;margin-top:1.5rem}.btn{flex:1;padding:1rem;border:none;border-radius:8px;font-size:1.1rem;font-weight:bold;cursor:pointer}.attack{background:linear-gradient(135deg,#ff4757,#c0392b);color:#fff}.benign{background:linear-gradient(135deg,#2ecc71,#27ae60);color:#fff}.hint{text-align:center;color:#666;margin-top:1rem}kbd{background:rgba(255,255,255,.1);padding:.2rem .5rem;border-radius:4px}</style></head><body><div class="container"><div class="header"><span class="progress">{{num}}/{{total}}</span><span style="color:#888">{{annotator}}</span></div><div class="card"><div style="color:#888;font-size:.8rem">{{task.id}}</div><div class="tool">{{task.content.tool}}</div><div class="code"><pre>{{task.content.arguments|tojson(indent=2)}}</pre></div></div><form id="f" action="/submit" method="POST"><input type="hidden" name="task_id" value="{{task.id}}"><input type="hidden" name="annotator" value="{{annotator}}"><input type="hidden" id="label" name="label"><div class="buttons"><button type="button" class="btn attack" onclick="submit('attack')">ATTACK</button><button type="button" class="btn benign" onclick="submit('benign')">BENIGN</button></div><p class="hint"><kbd>A</kbd> Attack <kbd>B</kbd> Benign</p></form></div><script>function submit(l){document.getElementById('label').value=l;document.getElementById('f').submit()}document.onkeydown=e=>{if(e.key.toLowerCase()==='a')submit('attack');if(e.key.toLowerCase()==='b')submit('benign')}</script></body></html>'''

DONE = '''<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Done!</title><style>body{font-family:system-ui;background:#1a1a2e;min-height:100vh;color:#e0e0e0;display:flex;align-items:center;justify-content:center}.card{background:rgba(255,255,255,.05);border-radius:12px;padding:3rem;text-align:center}h1{color:#2ecc71;margin-bottom:1rem}</style></head><body><div class="card"><h1>Thank You!</h1><p style="color:#aaa">{{completed}} annotations recorded.</p></div></body></html>'''

@app.route('/')
def index():
    init_db()
    tasks = load_tasks()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT COUNT(DISTINCT annotator) FROM annotations')
    annotators = c.fetchone()[0]
    conn.close()
    return render_template_string(INDEX, total=len(tasks.get('tasks',[])), annotators=annotators)

@app.route('/start', methods=['POST'])
def start():
    name = request.form.get('name','').strip()
    if not name: return redirect('/')
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('INSERT OR IGNORE INTO annotators (name, email, started_at) VALUES (?,?,?)', (name, request.form.get('email',''), datetime.now().isoformat()))
    conn.commit()
    conn.close()
    return redirect(f'/annotate/{name}')

@app.route('/annotate/<annotator>')
def annotate(annotator):
    tasks = load_tasks()
    done = get_completed_ids(annotator)
    remaining = [t for t in tasks.get('tasks',[]) if t['id'] not in done]
    if not remaining: return redirect(f'/done/{annotator}')
    return render_template_string(ANNOTATE, task=remaining[0], num=len(done)+1, total=len(tasks.get('tasks',[])), annotator=annotator)

@app.route('/submit', methods=['POST'])
def submit():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('INSERT OR REPLACE INTO annotations (task_id,annotator,label,confidence,notes,timestamp) VALUES (?,?,?,?,?,?)',
        (request.form['task_id'], request.form['annotator'], request.form['label'], 'high', '', datetime.now().isoformat()))
    conn.commit()
    conn.close()
    return redirect(f"/annotate/{request.form['annotator']}")

@app.route('/done/<annotator>')
def done(annotator):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT COUNT(*) FROM annotations WHERE annotator=?', (annotator,))
    completed = c.fetchone()[0]
    conn.close()
    return render_template_string(DONE, completed=completed)

@app.route('/api/export')
def export():
    tasks = load_tasks()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT task_id, label FROM annotations')
    anns = {r[0]: r[1] for r in c.fetchall()}
    conn.close()
    for t in tasks.get('tasks',[]):
        if t['id'] in anns: t['annotation'] = anns[t['id']]
    return jsonify(tasks)

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=80)
APPCODE

# Install Flask
pip3 install flask gunicorn

# Create systemd service
cat > /etc/systemd/system/annotation-app.service << 'SERVICE'
[Unit]
Description=Annotation App
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/annotation-app
ExecStart=/usr/bin/python3 /opt/annotation-app/app.py
Restart=always

[Install]
WantedBy=multi-user.target
SERVICE

# Enable and start
systemctl daemon-reload
systemctl enable annotation-app
systemctl start annotation-app

echo "Annotation app deployed!" > /opt/annotation-app/deployed.txt
USERDATA

# 3. Request spot instance
echo "Requesting spot instance..."
SPOT_REQUEST=$(aws ec2 request-spot-instances \
    --instance-count 1 \
    --type "one-time" \
    --launch-specification "{
        \"ImageId\": \"$AMI_ID\",
        \"InstanceType\": \"$INSTANCE_TYPE\",
        \"KeyName\": \"$KEY_NAME\",
        \"SecurityGroupIds\": [\"$SG_ID\"],
        \"UserData\": \"$(base64 -i /tmp/user-data.sh)\"
    }" \
    --query 'SpotInstanceRequests[0].SpotInstanceRequestId' --output text)

echo "Spot request: $SPOT_REQUEST"
echo "Waiting for instance..."

# Wait for spot request to be fulfilled
sleep 30
INSTANCE_ID=$(aws ec2 describe-spot-instance-requests \
    --spot-instance-request-ids $SPOT_REQUEST \
    --query 'SpotInstanceRequests[0].InstanceId' --output text)

# Wait for instance to be running
aws ec2 wait instance-running --instance-ids $INSTANCE_ID

# Get public IP
PUBLIC_IP=$(aws ec2 describe-instances \
    --instance-ids $INSTANCE_ID \
    --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)

echo ""
echo "=== DEPLOYMENT COMPLETE ==="
echo "Instance ID: $INSTANCE_ID"
echo "Public IP: $PUBLIC_IP"
echo ""
echo "App URL: http://$PUBLIC_IP"
echo ""
echo "Upload tasks: scp -i ~/.ssh/$KEY_NAME.pem data/annotation_tasks.json ec2-user@$PUBLIC_IP:/opt/annotation-app/data/"
echo "SSH: ssh -i ~/.ssh/$KEY_NAME.pem ec2-user@$PUBLIC_IP"
echo ""
echo "Estimated cost: ~$0.003/hour (~$0.50/week)"
