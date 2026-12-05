# Dockerfile for ADK agent system
FROM python:3.13-slim-bookworm

WORKDIR /app

# Copy requirements and install dependencies
COPY requirements.txt .
COPY packages/ packages/
RUN pip install --no-cache-dir -r requirements.txt

# Copy your agent code
COPY . .

# Set environment variables
ENV PORT=8080

# Run the application
CMD ["python", "src/api_server.py"]