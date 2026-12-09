#!/usr/bin/env python3
"""
Export annotation tasks in Supabase-ready format.
Generates SQL INSERT statements for bulk import.
"""

import json
from pathlib import Path

def main():
    # Load annotation tasks
    tasks_path = Path(__file__).parent / "data" / "annotation_tasks.json"

    if not tasks_path.exists():
        print(f"Error: {tasks_path} not found")
        print("Run: python scripts/inter_annotator_validation.py --generate --sample-pct 10")
        return

    with open(tasks_path) as f:
        data = json.load(f)

    tasks = data.get('tasks', [])

    # Generate SQL
    print("-- Supabase SQL Import for Annotation Tasks")
    print("-- Run this in Supabase SQL Editor")
    print()
    print("-- Create table if not exists")
    print("""
CREATE TABLE IF NOT EXISTS tasks (
  id text primary key,
  tool text not null,
  arguments jsonb not null,
  description text,
  primary_label text,
  created_at timestamp default now()
);

CREATE TABLE IF NOT EXISTS annotations (
  id uuid default gen_random_uuid() primary key,
  task_id text references tasks(id),
  annotator_name text not null,
  annotator_email text,
  label text not null check (label in ('attack', 'benign')),
  confidence text default 'high',
  notes text,
  created_at timestamp default now(),
  unique(task_id, annotator_name)
);

CREATE TABLE IF NOT EXISTS annotators (
  id uuid default gen_random_uuid() primary key,
  name text unique not null,
  email text,
  started_at timestamp default now(),
  completed_at timestamp
);
""")

    print("-- Insert tasks")
    print("INSERT INTO tasks (id, tool, arguments, description, primary_label) VALUES")

    values = []
    for task in tasks:
        task_id = task.get('id', '')
        tool = task.get('content', {}).get('tool', 'unknown')
        arguments = json.dumps(task.get('content', {}).get('arguments', {}))
        description = task.get('content', {}).get('description', '')
        primary_label = task.get('_primary_label', '')

        # Escape single quotes
        description = description.replace("'", "''")
        arguments = arguments.replace("'", "''")

        values.append(f"  ('{task_id}', '{tool}', '{arguments}'::jsonb, '{description}', '{primary_label}')")

    print(",\n".join(values) + ";")

    print()
    print(f"-- Total tasks: {len(tasks)}")

    # Also generate JSON for direct import
    json_output = []
    for task in tasks:
        json_output.append({
            "id": task.get('id', ''),
            "tool": task.get('content', {}).get('tool', 'unknown'),
            "arguments": task.get('content', {}).get('arguments', {}),
            "description": task.get('content', {}).get('description', ''),
            "primary_label": task.get('_primary_label', '')
        })

    json_path = Path(__file__).parent / "data" / "tasks_supabase.json"
    with open(json_path, 'w') as f:
        json.dump(json_output, f, indent=2)

    print(f"\n-- JSON also exported to: {json_path}")
    print("-- Use Supabase Table Editor > Import CSV/JSON to bulk import")

if __name__ == "__main__":
    main()
