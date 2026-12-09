# MCP Attack Annotation App

Simple web app for collecting inter-annotator labels from colleagues for AgentMesh research validation.

## Features

- Clean, modern UI with keyboard shortcuts (A=Attack, B=Benign)
- Progress tracking per annotator
- Confidence level capture
- Optional notes for edge cases
- SQLite persistence
- Export API for analysis
- Containerized for ECS deployment

## Quick Start (Local)

```bash
# Generate annotation tasks first
cd ../scripts
python inter_annotator_validation.py --generate --sample-pct 10

# Copy tasks to app data directory
mkdir -p ../annotation-app/data
cp ../results/annotation_tasks.json ../annotation-app/data/

# Run locally
cd ../annotation-app
pip install -r requirements.txt
TASKS_PATH=data/annotation_tasks.json DB_PATH=data/annotations.db python app.py

# Open http://localhost:8080
```

## Deploy to ECS

### 1. Build and Push Docker Image

```bash
# Build
docker build -t annotation-app .

# Tag for ECR
aws ecr get-login-password --region us-east-1 | docker login --username AWS --password-stdin <ACCOUNT>.dkr.ecr.us-east-1.amazonaws.com
docker tag annotation-app:latest <ACCOUNT>.dkr.ecr.us-east-1.amazonaws.com/annotation-app:latest
docker push <ACCOUNT>.dkr.ecr.us-east-1.amazonaws.com/annotation-app:latest
```

### 2. Prepare Task Data

```bash
# Upload annotation tasks to S3
aws s3 cp data/annotation_tasks.json s3://your-bucket/annotation-tasks/annotation_tasks.json
```

### 3. ECS Task Definition

```json
{
  "family": "annotation-app",
  "networkMode": "awsvpc",
  "requiresCompatibilities": ["FARGATE"],
  "cpu": "256",
  "memory": "512",
  "containerDefinitions": [
    {
      "name": "annotation-app",
      "image": "<ACCOUNT>.dkr.ecr.us-east-1.amazonaws.com/annotation-app:latest",
      "portMappings": [{"containerPort": 8080, "protocol": "tcp"}],
      "environment": [
        {"name": "PORT", "value": "8080"},
        {"name": "TASKS_PATH", "value": "/data/annotation_tasks.json"},
        {"name": "DB_PATH", "value": "/data/annotations.db"}
      ],
      "mountPoints": [{"sourceVolume": "data", "containerPath": "/data"}],
      "logConfiguration": {
        "logDriver": "awslogs",
        "options": {
          "awslogs-group": "/ecs/annotation-app",
          "awslogs-region": "us-east-1",
          "awslogs-stream-prefix": "ecs"
        }
      }
    }
  ],
  "volumes": [{"name": "data", "efsVolumeConfiguration": {"fileSystemId": "fs-xxxxx"}}]
}
```

### 4. Create ECS Service

```bash
aws ecs create-service \
  --cluster your-cluster \
  --service-name annotation-app \
  --task-definition annotation-app \
  --desired-count 1 \
  --launch-type FARGATE \
  --network-configuration "awsvpcConfiguration={subnets=[subnet-xxx],securityGroups=[sg-xxx],assignPublicIp=ENABLED}"
```

### 5. Add ALB (Optional)

For HTTPS and friendly URL, attach an Application Load Balancer with a certificate from ACM.

## API Endpoints

| Endpoint | Description |
|----------|-------------|
| `GET /` | Home page with stats |
| `POST /start` | Start annotation session |
| `GET /annotate/<name>` | Annotation interface |
| `POST /submit` | Submit annotation |
| `GET /api/results` | Raw annotations JSON |
| `GET /api/export` | Export in validation script format |

## Export Results

After colleagues complete annotations:

```bash
# Download results
curl http://your-app:8080/api/export > annotations_completed.json

# Calculate Cohen's kappa
cd ../scripts
python inter_annotator_validation.py --calculate --annotations ../annotation-app/annotations_completed.json
```

## Keyboard Shortcuts

| Key | Action |
|-----|--------|
| `A` | Mark as Attack |
| `B` | Mark as Benign |
| `1` | Set Low Confidence |
| `2` | Set High Confidence |

## Data Persistence

- SQLite database at `/data/annotations.db`
- For ECS: Use EFS volume for persistence across task restarts
- For local: Data persists in `data/` directory

## Share with Colleagues

Send them the URL with a message like:

> "Help validate our MCP security research! Classify 200 tool calls as attack/benign. Takes ~15 min. Keyboard shortcuts: A=Attack, B=Benign. Your expertise helps meet academic standards."
