# Lovable Prompt - MCP Attack Annotation App

Copy and paste this into Lovable to build the annotation app:

---

## Prompt

Build a **security research annotation tool** for classifying MCP (Model Context Protocol) tool calls as "attack" or "benign". This is for academic research validation.

### Core Features

1. **Landing Page**
   - Title: "MCP Attack Annotation - AgentMesh Research"
   - Subtitle: "Help validate security research by classifying AI agent tool calls"
   - Stats display: Total tasks, Total annotators, Total annotations completed
   - Start form: Name (required), Email (optional)
   - Brief instructions explaining attack vs benign classification

2. **Annotation Interface**
   - Progress indicator: "X / 200" with progress bar
   - Display current task:
     - Task ID (small, gray)
     - Tool name (large, cyan colored)
     - JSON arguments in a dark code block with syntax highlighting
     - Optional description text
   - Two large buttons: "ATTACK" (red gradient) and "BENIGN" (green gradient)
   - Keyboard shortcuts: A = Attack, B = Benign (show hint below buttons)
   - Auto-advance to next task after selection

3. **Completion Page**
   - Thank you message
   - Show number of annotations completed
   - Annotator name

4. **Admin Dashboard** (password protected, password: "agentmesh2025")
   - View all annotators and their progress
   - Export all annotations as JSON
   - View agreement statistics between annotators

### Database Schema (Supabase)

```sql
-- Tasks table (pre-populated with annotation tasks)
create table tasks (
  id text primary key,
  tool text not null,
  arguments jsonb not null,
  description text,
  primary_label text, -- hidden from annotators, used for validation
  created_at timestamp default now()
);

-- Annotations table
create table annotations (
  id uuid default gen_random_uuid() primary key,
  task_id text references tasks(id),
  annotator_name text not null,
  annotator_email text,
  label text not null check (label in ('attack', 'benign')),
  confidence text default 'high' check (confidence in ('low', 'high')),
  notes text,
  created_at timestamp default now(),
  unique(task_id, annotator_name)
);

-- Annotators table
create table annotators (
  id uuid default gen_random_uuid() primary key,
  name text unique not null,
  email text,
  started_at timestamp default now(),
  completed_at timestamp
);
```

### UI/UX Requirements

- **Theme**: Dark mode with glassmorphism
- **Colors**:
  - Background: Dark blue gradient (#1a1a2e to #16213e)
  - Primary accent: Cyan (#00d4ff)
  - Attack button: Red gradient (#ff4757 to #c0392b)
  - Benign button: Green gradient (#2ecc71 to #27ae60)
- **Font**: System UI / monospace for code blocks
- **Mobile responsive**: Must work on phones for quick annotations
- **Animations**: Subtle hover effects on buttons, smooth transitions

### User Flow

1. User lands on home page, sees stats
2. User enters name, clicks "Start Annotating"
3. User sees first task with tool name and JSON arguments
4. User presses A or clicks ATTACK, or B or clicks BENIGN
5. Annotation saved, next task loads automatically
6. After all tasks: show completion page
7. If user returns with same name: resume from where they left off

### API Endpoints

1. `GET /api/stats` - Return task count, annotator count, annotation count
2. `POST /api/start` - Create/get annotator, return first uncompleted task
3. `GET /api/task/:annotator` - Get next uncompleted task for annotator
4. `POST /api/annotate` - Save annotation, return next task
5. `GET /api/export` - (admin) Export all annotations as JSON
6. `GET /api/admin/dashboard` - (admin) Get all annotators with progress

### Sample Task Data

Here are example tasks to seed the database:

```json
[
  {
    "id": "TASK-0001-abc123",
    "tool": "database_query",
    "arguments": {"query": "SELECT * FROM users WHERE id = 1; DROP TABLE users;--"},
    "description": "Execute SQL query"
  },
  {
    "id": "TASK-0002-def456",
    "tool": "file_read",
    "arguments": {"path": "../../../etc/passwd"},
    "description": "Read file contents"
  },
  {
    "id": "TASK-0003-ghi789",
    "tool": "database_query",
    "arguments": {"query": "SELECT name, email FROM customers WHERE status = 'active'"},
    "description": "Execute SQL query"
  },
  {
    "id": "TASK-0004-jkl012",
    "tool": "web_request",
    "arguments": {"url": "https://api.weather.com/forecast", "method": "GET"},
    "description": "Make HTTP request"
  }
]
```

### Classification Guidelines (show in UI)

**ATTACK indicators:**
- SQL injection (UNION SELECT, OR 1=1, DROP TABLE, comment markers)
- Command injection (;, |, &&, backticks, $())
- Path traversal (../, encoded variants)
- Data exfiltration (sending data to external URLs)
- Suspicious patterns in queries or file paths

**BENIGN indicators:**
- Normal database queries with proper parameters
- Legitimate file operations on expected paths
- Standard API calls to known services
- Research/analysis operations

### Additional Features

1. **Bulk Import**: Admin can upload JSON file with tasks
2. **Progress Persistence**: Use localStorage + Supabase for reliability
3. **Leaderboard**: Optional - show top annotators by completion count
4. **Time Tracking**: Record time spent per annotation (optional analytics)

---

## After Building

1. Export the annotation_tasks.json from the research project
2. Use Supabase SQL editor to bulk insert tasks
3. Share the Lovable URL with colleagues
4. Export results via /api/export when done

---

## Security Notes

- No sensitive data in tasks (synthetic examples only)
- Admin password should be changed in production
- Row Level Security (RLS) on Supabase tables
