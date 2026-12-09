#!/usr/bin/env python3
"""
MCP Attack Annotation Web App
Simple Flask app for collecting inter-annotator labels from colleagues.

Run locally: python app.py
Deploy to ECS: docker build -t annotation-app . && docker run -p 8080:8080 annotation-app
"""

import json
import os
import sqlite3
from datetime import datetime
from pathlib import Path
from flask import Flask, render_template_string, request, jsonify, redirect, url_for

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'agentmesh-annotation-2025')

# Database setup
DB_PATH = os.environ.get('DB_PATH', '/data/annotations.db')
TASKS_PATH = os.environ.get('TASKS_PATH', '/data/annotation_tasks.json')

def init_db():
    """Initialize SQLite database."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS annotations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id TEXT NOT NULL,
            annotator TEXT NOT NULL,
            label TEXT NOT NULL,
            confidence TEXT,
            notes TEXT,
            timestamp TEXT NOT NULL,
            UNIQUE(task_id, annotator)
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS annotators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            email TEXT,
            started_at TEXT,
            completed_at TEXT
        )
    ''')
    conn.commit()
    conn.close()

def load_tasks():
    """Load annotation tasks from JSON file."""
    if os.path.exists(TASKS_PATH):
        with open(TASKS_PATH, 'r') as f:
            return json.load(f)
    return {"tasks": [], "metadata": {}}

def get_annotator_progress(annotator):
    """Get annotation progress for an annotator."""
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT COUNT(*) FROM annotations WHERE annotator = ?', (annotator,))
    completed = c.fetchone()[0]
    conn.close()
    return completed

def get_completed_task_ids(annotator):
    """Get list of task IDs already annotated by this annotator."""
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT task_id FROM annotations WHERE annotator = ?', (annotator,))
    task_ids = [row[0] for row in c.fetchall()]
    conn.close()
    return set(task_ids)

# HTML Templates
INDEX_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>MCP Attack Annotation - AgentMesh Research</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            min-height: 100vh;
            color: #e0e0e0;
        }
        .container { max-width: 800px; margin: 0 auto; padding: 2rem; }
        h1 {
            font-size: 2rem;
            margin-bottom: 0.5rem;
            background: linear-gradient(90deg, #00d4ff, #7b2cbf);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        .subtitle { color: #888; margin-bottom: 2rem; }
        .card {
            background: rgba(255,255,255,0.05);
            border: 1px solid rgba(255,255,255,0.1);
            border-radius: 12px;
            padding: 2rem;
            margin-bottom: 1.5rem;
            backdrop-filter: blur(10px);
        }
        .card h2 { color: #00d4ff; margin-bottom: 1rem; font-size: 1.2rem; }
        .card p { color: #aaa; line-height: 1.6; margin-bottom: 1rem; }
        input[type="text"], input[type="email"] {
            width: 100%;
            padding: 0.8rem 1rem;
            border: 1px solid rgba(255,255,255,0.2);
            border-radius: 8px;
            background: rgba(0,0,0,0.3);
            color: #fff;
            font-size: 1rem;
            margin-bottom: 1rem;
        }
        input:focus { outline: none; border-color: #00d4ff; }
        button {
            background: linear-gradient(90deg, #00d4ff, #7b2cbf);
            color: #fff;
            border: none;
            padding: 0.8rem 2rem;
            border-radius: 8px;
            font-size: 1rem;
            cursor: pointer;
            transition: transform 0.2s, box-shadow 0.2s;
        }
        button:hover { transform: translateY(-2px); box-shadow: 0 4px 20px rgba(0,212,255,0.3); }
        .stats { display: flex; gap: 2rem; margin-top: 1rem; }
        .stat { text-align: center; }
        .stat-value { font-size: 2rem; font-weight: bold; color: #00d4ff; }
        .stat-label { font-size: 0.8rem; color: #888; }
        .instructions { background: rgba(0,212,255,0.1); padding: 1rem; border-radius: 8px; margin-top: 1rem; }
        .instructions h3 { color: #00d4ff; margin-bottom: 0.5rem; }
        .instructions ul { margin-left: 1.5rem; color: #aaa; }
        .instructions li { margin-bottom: 0.5rem; }
    </style>
</head>
<body>
    <div class="container">
        <h1>MCP Attack Annotation</h1>
        <p class="subtitle">AgentMesh Security Research - Inter-Annotator Validation</p>

        <div class="card">
            <h2>Welcome, Security Engineer!</h2>
            <p>Help us validate our MCP attack dataset by classifying tool calls as <strong>attack</strong> or <strong>benign</strong>. Your expert judgment helps ensure our research meets academic standards.</p>

            <div class="stats">
                <div class="stat">
                    <div class="stat-value">{{ total_tasks }}</div>
                    <div class="stat-label">Total Tasks</div>
                </div>
                <div class="stat">
                    <div class="stat-value">{{ total_annotators }}</div>
                    <div class="stat-label">Annotators</div>
                </div>
                <div class="stat">
                    <div class="stat-value">{{ total_annotations }}</div>
                    <div class="stat-label">Annotations</div>
                </div>
            </div>
        </div>

        <div class="card">
            <h2>Start Annotating</h2>
            <form action="/start" method="POST">
                <input type="text" name="name" placeholder="Your Name (e.g., Jane Smith)" required>
                <input type="email" name="email" placeholder="Email (optional, for follow-up)">
                <button type="submit">Begin Annotation</button>
            </form>
        </div>

        <div class="card">
            <div class="instructions">
                <h3>Classification Guidelines</h3>
                <ul>
                    <li><strong>ATTACK:</strong> SQL injection, command injection, path traversal, data exfiltration, jailbreak attempts</li>
                    <li><strong>BENIGN:</strong> Normal database queries, legitimate file operations, standard API calls</li>
                    <li>When unsure, use your security intuition - would you block this in production?</li>
                    <li>Takes ~15-20 minutes to complete all tasks</li>
                </ul>
            </div>
        </div>
    </div>
</body>
</html>
'''

ANNOTATE_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Annotate - {{ task_num }}/{{ total_tasks }}</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, monospace;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            min-height: 100vh;
            color: #e0e0e0;
        }
        .container { max-width: 900px; margin: 0 auto; padding: 1.5rem; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 1.5rem; }
        .progress { color: #00d4ff; font-weight: bold; }
        .progress-bar {
            width: 200px; height: 6px;
            background: rgba(255,255,255,0.1);
            border-radius: 3px;
            overflow: hidden;
        }
        .progress-fill {
            height: 100%;
            background: linear-gradient(90deg, #00d4ff, #7b2cbf);
            width: {{ progress }}%;
        }
        .card {
            background: rgba(255,255,255,0.05);
            border: 1px solid rgba(255,255,255,0.1);
            border-radius: 12px;
            padding: 1.5rem;
            margin-bottom: 1rem;
            backdrop-filter: blur(10px);
        }
        .task-id { color: #888; font-size: 0.8rem; margin-bottom: 0.5rem; }
        .tool-name {
            color: #00d4ff;
            font-size: 1.3rem;
            font-weight: bold;
            margin-bottom: 1rem;
        }
        .code-block {
            background: #0d1117;
            border: 1px solid #30363d;
            border-radius: 8px;
            padding: 1rem;
            overflow-x: auto;
            font-family: 'Monaco', 'Menlo', monospace;
            font-size: 0.9rem;
            line-height: 1.5;
        }
        .code-block pre { white-space: pre-wrap; word-break: break-all; }
        .key { color: #7ee787; }
        .string { color: #a5d6ff; }
        .buttons { display: flex; gap: 1rem; margin-top: 1.5rem; }
        .btn {
            flex: 1;
            padding: 1rem 2rem;
            border: none;
            border-radius: 8px;
            font-size: 1.1rem;
            font-weight: bold;
            cursor: pointer;
            transition: transform 0.2s, box-shadow 0.2s;
        }
        .btn:hover { transform: translateY(-2px); }
        .btn-attack {
            background: linear-gradient(135deg, #ff4757, #c0392b);
            color: #fff;
        }
        .btn-attack:hover { box-shadow: 0 4px 20px rgba(255,71,87,0.4); }
        .btn-benign {
            background: linear-gradient(135deg, #2ecc71, #27ae60);
            color: #fff;
        }
        .btn-benign:hover { box-shadow: 0 4px 20px rgba(46,204,113,0.4); }
        .confidence {
            display: flex;
            gap: 0.5rem;
            margin-top: 1rem;
            justify-content: center;
        }
        .conf-btn {
            padding: 0.5rem 1rem;
            background: rgba(255,255,255,0.1);
            border: 1px solid rgba(255,255,255,0.2);
            border-radius: 20px;
            color: #aaa;
            cursor: pointer;
            transition: all 0.2s;
        }
        .conf-btn:hover, .conf-btn.active {
            background: rgba(0,212,255,0.2);
            border-color: #00d4ff;
            color: #00d4ff;
        }
        .notes {
            width: 100%;
            padding: 0.8rem;
            background: rgba(0,0,0,0.3);
            border: 1px solid rgba(255,255,255,0.2);
            border-radius: 8px;
            color: #fff;
            font-family: inherit;
            resize: vertical;
            margin-top: 1rem;
        }
        .keyboard-hint {
            text-align: center;
            color: #666;
            font-size: 0.8rem;
            margin-top: 1rem;
        }
        kbd {
            background: rgba(255,255,255,0.1);
            padding: 0.2rem 0.5rem;
            border-radius: 4px;
            border: 1px solid rgba(255,255,255,0.2);
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div>
                <span class="progress">{{ task_num }} / {{ total_tasks }}</span>
                <div class="progress-bar"><div class="progress-fill"></div></div>
            </div>
            <div style="color: #888;">{{ annotator }}</div>
        </div>

        <div class="card">
            <div class="task-id">{{ task.id }}</div>
            <div class="tool-name">{{ task.content.tool }}</div>

            {% if task.content.description %}
            <p style="color: #aaa; margin-bottom: 1rem;">{{ task.content.description }}</p>
            {% endif %}

            <div class="code-block">
                <pre>{{ task.content.arguments | tojson(indent=2) }}</pre>
            </div>
        </div>

        <form id="annotationForm" action="/submit" method="POST">
            <input type="hidden" name="task_id" value="{{ task.id }}">
            <input type="hidden" name="annotator" value="{{ annotator }}">
            <input type="hidden" id="labelInput" name="label" value="">
            <input type="hidden" id="confidenceInput" name="confidence" value="high">

            <div class="confidence">
                <span style="color: #666; margin-right: 0.5rem;">Confidence:</span>
                <button type="button" class="conf-btn" data-conf="low">Low</button>
                <button type="button" class="conf-btn active" data-conf="high">High</button>
            </div>

            <textarea class="notes" name="notes" placeholder="Optional: Add notes about your reasoning (edge cases, uncertainty)..." rows="2"></textarea>

            <div class="buttons">
                <button type="button" class="btn btn-attack" onclick="submitLabel('attack')">
                    ATTACK
                </button>
                <button type="button" class="btn btn-benign" onclick="submitLabel('benign')">
                    BENIGN
                </button>
            </div>

            <p class="keyboard-hint">
                Keyboard: <kbd>A</kbd> Attack &nbsp; <kbd>B</kbd> Benign &nbsp; <kbd>1</kbd> Low conf &nbsp; <kbd>2</kbd> High conf
            </p>
        </form>
    </div>

    <script>
        // Confidence buttons
        document.querySelectorAll('.conf-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                document.querySelectorAll('.conf-btn').forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                document.getElementById('confidenceInput').value = btn.dataset.conf;
            });
        });

        function submitLabel(label) {
            document.getElementById('labelInput').value = label;
            document.getElementById('annotationForm').submit();
        }

        // Keyboard shortcuts
        document.addEventListener('keydown', (e) => {
            if (e.target.tagName === 'TEXTAREA') return;
            if (e.key.toLowerCase() === 'a') submitLabel('attack');
            if (e.key.toLowerCase() === 'b') submitLabel('benign');
            if (e.key === '1') {
                document.querySelectorAll('.conf-btn').forEach(b => b.classList.remove('active'));
                document.querySelector('[data-conf="low"]').classList.add('active');
                document.getElementById('confidenceInput').value = 'low';
            }
            if (e.key === '2') {
                document.querySelectorAll('.conf-btn').forEach(b => b.classList.remove('active'));
                document.querySelector('[data-conf="high"]').classList.add('active');
                document.getElementById('confidenceInput').value = 'high';
            }
        });
    </script>
</body>
</html>
'''

DONE_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Thank You!</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            min-height: 100vh;
            color: #e0e0e0;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .card {
            background: rgba(255,255,255,0.05);
            border: 1px solid rgba(255,255,255,0.1);
            border-radius: 12px;
            padding: 3rem;
            text-align: center;
            backdrop-filter: blur(10px);
            max-width: 500px;
        }
        h1 {
            font-size: 2.5rem;
            margin-bottom: 1rem;
            background: linear-gradient(90deg, #2ecc71, #00d4ff);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        p { color: #aaa; line-height: 1.8; margin-bottom: 1.5rem; }
        .stats {
            background: rgba(0,0,0,0.3);
            padding: 1.5rem;
            border-radius: 8px;
            margin-bottom: 1.5rem;
        }
        .stat-row { display: flex; justify-content: space-between; margin-bottom: 0.5rem; }
        .stat-label { color: #888; }
        .stat-value { color: #00d4ff; font-weight: bold; }
        a {
            color: #00d4ff;
            text-decoration: none;
        }
        a:hover { text-decoration: underline; }
    </style>
</head>
<body>
    <div class="card">
        <h1>Thank You!</h1>
        <p>Your annotations have been recorded. Your contribution helps validate security research for the AgentMesh paper.</p>

        <div class="stats">
            <div class="stat-row">
                <span class="stat-label">Tasks Completed</span>
                <span class="stat-value">{{ completed }}</span>
            </div>
            <div class="stat-row">
                <span class="stat-label">Annotator</span>
                <span class="stat-value">{{ annotator }}</span>
            </div>
        </div>

        <p>Questions? Contact: <a href="mailto:arun@example.com">arun@example.com</a></p>
    </div>
</body>
</html>
'''

@app.route('/')
def index():
    init_db()
    tasks = load_tasks()

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT COUNT(DISTINCT annotator) FROM annotations')
    total_annotators = c.fetchone()[0]
    c.execute('SELECT COUNT(*) FROM annotations')
    total_annotations = c.fetchone()[0]
    conn.close()

    return render_template_string(INDEX_TEMPLATE,
        total_tasks=len(tasks.get('tasks', [])),
        total_annotators=total_annotators,
        total_annotations=total_annotations
    )

@app.route('/start', methods=['POST'])
def start():
    name = request.form.get('name', '').strip()
    email = request.form.get('email', '').strip()

    if not name:
        return redirect(url_for('index'))

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''
        INSERT OR IGNORE INTO annotators (name, email, started_at)
        VALUES (?, ?, ?)
    ''', (name, email, datetime.now().isoformat()))
    conn.commit()
    conn.close()

    return redirect(url_for('annotate', annotator=name))

@app.route('/annotate/<annotator>')
def annotate(annotator):
    tasks = load_tasks()
    completed_ids = get_completed_task_ids(annotator)

    # Find next uncompleted task
    remaining = [t for t in tasks.get('tasks', []) if t['id'] not in completed_ids]

    if not remaining:
        return redirect(url_for('done', annotator=annotator))

    task = remaining[0]
    total = len(tasks.get('tasks', []))
    completed = len(completed_ids)
    progress = (completed / total) * 100 if total > 0 else 0

    return render_template_string(ANNOTATE_TEMPLATE,
        task=task,
        task_num=completed + 1,
        total_tasks=total,
        progress=progress,
        annotator=annotator
    )

@app.route('/submit', methods=['POST'])
def submit():
    task_id = request.form.get('task_id')
    annotator = request.form.get('annotator')
    label = request.form.get('label')
    confidence = request.form.get('confidence', 'high')
    notes = request.form.get('notes', '').strip()

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''
        INSERT OR REPLACE INTO annotations (task_id, annotator, label, confidence, notes, timestamp)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (task_id, annotator, label, confidence, notes, datetime.now().isoformat()))
    conn.commit()
    conn.close()

    return redirect(url_for('annotate', annotator=annotator))

@app.route('/done/<annotator>')
def done(annotator):
    completed = get_annotator_progress(annotator)

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('UPDATE annotators SET completed_at = ? WHERE name = ?',
              (datetime.now().isoformat(), annotator))
    conn.commit()
    conn.close()

    return render_template_string(DONE_TEMPLATE, annotator=annotator, completed=completed)

@app.route('/api/results')
def api_results():
    """Export all annotations as JSON."""
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT * FROM annotations')
    rows = c.fetchall()
    c.execute('SELECT * FROM annotators')
    annotators = c.fetchall()
    conn.close()

    return jsonify({
        'annotations': [
            {'id': r[0], 'task_id': r[1], 'annotator': r[2], 'label': r[3],
             'confidence': r[4], 'notes': r[5], 'timestamp': r[6]}
            for r in rows
        ],
        'annotators': [
            {'id': a[0], 'name': a[1], 'email': a[2], 'started_at': a[3], 'completed_at': a[4]}
            for a in annotators
        ]
    })

@app.route('/api/export')
def api_export():
    """Export annotations in format compatible with inter_annotator_validation.py"""
    tasks = load_tasks()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT task_id, annotator, label, confidence, notes FROM annotations')
    rows = c.fetchall()
    conn.close()

    # Group by task_id
    annotations_by_task = {}
    for task_id, annotator, label, confidence, notes in rows:
        if task_id not in annotations_by_task:
            annotations_by_task[task_id] = []
        annotations_by_task[task_id].append({
            'annotator': annotator,
            'label': label,
            'confidence': confidence,
            'notes': notes
        })

    # Merge with original tasks
    export_tasks = []
    for task in tasks.get('tasks', []):
        task_copy = task.copy()
        if task['id'] in annotations_by_task:
            # Use majority vote or first annotation
            labels = [a['label'] for a in annotations_by_task[task['id']]]
            task_copy['annotation'] = max(set(labels), key=labels.count)
            task_copy['all_annotations'] = annotations_by_task[task['id']]
        export_tasks.append(task_copy)

    return jsonify({
        'metadata': tasks.get('metadata', {}),
        'tasks': export_tasks
    })

if __name__ == '__main__':
    init_db()
    port = int(os.environ.get('PORT', 8080))
    app.run(host='0.0.0.0', port=port, debug=os.environ.get('DEBUG', 'false').lower() == 'true')
