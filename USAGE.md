# DAST-Agent Usage Guide

## दोनों Modes कैसे Use करें

### 1️⃣ Simple Mode (जल्दी Testing के लिए)

**Kab Use करें**: Testing, development, या simple scans के लिए

```bash
# Install dependencies
pip install -e .
playwright install chromium

# CLI से scan
python main.py \
  --url "https://securityanalysisaiagent-production.up.railway.app/" \
  --repo "https://github.com/Shiv-kumar-AIML/SECURITY_ANALYSIS_AI_AGENT.git" \
  --scan-type standard \
  --modules xss sqli ssrf \
  --report json

# API server शुरू करो
python main.py --api --port 8000

# API test
curl -X POST http://localhost:8000/scan/quick \
  -H "X-API-Key: changeme" \
  -H "Content-Type: application/json" \
  -d '{
    "target_url": "https://target.app",
    "scan_type": "standard"
  }'
```

**Features:**
- ✅ Zero external dependencies (No Redis/PostgreSQL needed)
- ✅ Fast setup
- ✅ Background threads use hote hain
- ❌ Limited scalability
- ❌ No distributed scanning

---

### 2️⃣ Enterprise Mode (Production के लिए)

**Kab Use करें**: Production deployments, distributed scanning, enterprise features

```bash
# 1. .env configure करो
cat > .env <<EOF
LLM_PROVIDER=openai
OPENAI_API_KEY=your-openai-key
OPENAI_MODEL=gpt-4.1-nano
DAST_API_KEY=your-secure-api-key
DATABASE_URL=postgresql://dast:dast@localhost:5432/dast_agent
CELERY_BROKER_URL=redis://localhost:6379/0
REDIS_URL=redis://localhost:6379/2
EOF

# 2. Docker Compose se full stack start
cd docker
docker compose up -d

# 3. Logs dekho
docker compose logs -f api

# 4. Health check
curl http://localhost:8000/
# Response: {"mode": "enterprise (Celery)", ...}

# 5. Scan submit karo
SCAN_ID=$(curl -s -X POST http://localhost:8000/scan/quick \
  -H "X-API-Key: your-secure-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "target_url": "https://target.app",
    "scan_type": "full"
  }' | jq -r '.scan_id')

echo "Scan ID: $SCAN_ID"

# 6. Status check
curl http://localhost:8000/scan/$SCAN_ID/status \
  -H "X-API-Key: your-secure-api-key"

# 7. Results fetch (jab complete ho jaye)
curl http://localhost:8000/scan/$SCAN_ID/results \
  -H "X-API-Key: your-secure-api-key" > results.json

# 8. SARIF format (CI/CD ke liye)
curl "http://localhost:8000/scan/$SCAN_ID/results?format=sarif" \
  -H "X-API-Key: your-secure-api-key" > results.sarif
```

**Enterprise Features:**
- ✅ **Distributed Workers**: 2+ Celery workers parallel scanning
- ✅ **PostgreSQL**: Persistent storage for scans & findings
- ✅ **Redis**: State management & task queue
- ✅ **SARIF Output**: GitHub/GitLab security tab integration
- ✅ **Governance Layer**: RBAC, audit logs, scope contracts
- ✅ **HITL**: Human-in-the-loop approval workflows
- ✅ **Checkpointing**: Pause/resume scans
- ✅ **Auto-scaling**: Kubernetes HPA support

---

## Container Management

```bash
# Start all services
docker compose up -d

# Stop all services
docker compose down

# Restart specific service
docker compose restart api

# Scale workers
docker compose up -d --scale worker=4

# View logs
docker compose logs -f api
docker compose logs -f worker

# Clean everything (⚠️ data loss)
docker compose down -v
```

---

## Kubernetes Deployment

```bash
# Apply manifests
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/configmap.yaml
kubectl apply -f k8s/secrets.yaml
kubectl apply -f k8s/postgres-deployment.yaml
kubectl apply -f k8s/redis-deployment.yaml
kubectl apply -f k8s/api-deployment.yaml
kubectl apply -f k8s/worker-deployment.yaml
kubectl apply -f k8s/hpa.yaml

# Check status
kubectl get pods -n dast-agent
kubectl logs -n dast-agent deployment/dast-api

# Port forward for testing
kubectl port-forward -n dast-agent svc/dast-api 8000:8000
```

---

## Troubleshooting

### Simple Mode Issues

**Problem**: `ImportError: cannot import name 'parse_http_list'`
```bash
# Fix: Rename http folder to avoid stdlib conflict
mv http http_infra
```

**Problem**: Playwright browser not found
```bash
playwright install chromium
```

### Enterprise Mode Issues

**Problem**: API shows "simple (threading)" mode
```bash
# Check if Celery broker configured
grep CELERY_BROKER_URL .env

# Should be: CELERY_BROKER_URL=redis://redis:6379/0
```

**Problem**: Workers not processing tasks
```bash
# Check worker logs
docker compose logs worker

# Verify Redis connection
docker compose exec redis redis-cli ping
# Should return: PONG

# Restart workers
docker compose restart worker
```

**Problem**: Database connection failed
```bash
# Check PostgreSQL
docker compose exec postgres psql -U dast -d dast_agent -c "SELECT 1;"

# View database logs
docker compose logs postgres
```

---

## Reports Location

**Simple Mode**: `./reports/dast_scan_YYYYMMDD_HHMMSS.json`

**Enterprise Mode**:
- Database: `SELECT * FROM findings WHERE scan_id = 'xxx';`
- Files: `/app/reports/` inside container
- API: `GET /scan/{scan_id}/results`

---

## Security Best Practices

1. **API Key**: Always set strong `DAST_API_KEY` in production
2. **Safe Mode**: Keep `--no-safe-mode` disabled unless authorized
3. **Scope**: Use `--repo` for better context and fewer false positives
4. **Rate Limiting**: Adjust `--max-rps` to avoid overwhelming targets
5. **Authentication**: Test authenticated endpoints when possible

---

## Examples

### Light Scan (Quick)
```bash
python main.py --url https://example.com --scan-type light
```

### Full Scan with Auth
```bash
python main.py \
  --url https://app.example.com \
  --scan-type full \
  --auth-type bearer \
  --token "eyJhbGc..."
```

### Custom Modules
```bash
python main.py \
  --url https://api.example.com \
  --modules xss sqli csrf idor \
  --depth 5 \
  --max-rps 5
```

### Enterprise with Custom Config
```bash
curl -X POST http://localhost:8000/scan \
  -H "X-API-Key: your-key" \
  -H "Content-Type: application/json" \
  -d @scan_config.json
```

**scan_config.json:**
```json
{
  "target": {
    "base_url": "https://example.com",
    "repo_url": "https://github.com/org/repo"
  },
  "scan_config": {
    "scan_type": "full",
    "depth": 5,
    "max_requests_per_second": 10
  },
  "attack_modules": ["xss", "sqli", "ssrf", "idor"],
  "output": {
    "report_format": ["json", "pdf"],
    "severity_threshold": "medium"
  }
}
```
