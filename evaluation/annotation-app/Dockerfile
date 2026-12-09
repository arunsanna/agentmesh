FROM python:3.11-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy app
COPY app.py .

# Create data directory
RUN mkdir -p /data

# Environment
ENV PORT=8080
ENV DB_PATH=/data/annotations.db
ENV TASKS_PATH=/data/annotation_tasks.json

EXPOSE 8080

CMD ["python", "app.py"]
