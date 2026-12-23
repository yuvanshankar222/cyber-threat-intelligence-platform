# Deployment Guide (Beginner Steps)

## 1. Set Up MongoDB Atlas
1. Create a free account at [MongoDB Atlas](https://www.mongodb.com/cloud/atlas).
2. Create an **M0 Free** cluster in the region closest to your Cloud Run region.
3. Under **Database Access**, create a database user with `Read and write to any database` and save the password.
4. Under **Network Access**, add `0.0.0.0/0` (required for Cloud Run serverless egress unless you configure a VPC NAT).
5. Click **Connect → Drivers → Node.js** and copy the connection string (`mongodb+srv://...`). Replace `<password>` with your database user password and append a database name (e.g. `/sentinel_grid`).

## 2. Generate Strong Secrets
Generate random values in a terminal (or password manager):
```bash
openssl rand -hex 32   # use for SESSION_SECRET
openssl rand -hex 24   # use for CRON_TOKEN
```

## 3. Deploy to Google Cloud Run
Install the [Google Cloud CLI](https://cloud.google.com/sdk/docs/install), then run:
```bash
gcloud auth login
gcloud config set project YOUR_PROJECT_ID
gcloud services enable run.googleapis.com cloudbuild.googleapis.com secretmanager.googleapis.com cloudscheduler.googleapis.com

# Store secrets in Secret Manager (never commit them to Git)
printf '%s' "YOUR_MONGODB_URI" | gcloud secrets create MONGODB_URI --data-file=-
printf '%s' "YOUR_SESSION_SECRET" | gcloud secrets create SESSION_SECRET --data-file=-
printf '%s' "admin@yourdomain.com" | gcloud secrets create ADMIN_EMAIL --data-file=-
printf '%s' "YOUR_STRONG_ADMIN_PASSWORD" | gcloud secrets create ADMIN_PASSWORD --data-file=-
printf '%s' "YOUR_CRON_TOKEN" | gcloud secrets create CRON_TOKEN --data-file=-

# Optional feed/enrichment keys (omit any you don't have yet)
printf '%s' "YOUR_OTX_KEY" | gcloud secrets create OTX_KEY --data-file=-
printf '%s' "YOUR_ABUSEIPDB_KEY" | gcloud secrets create ABUSEIPDB_KEY --data-file=-

# Deploy from source using Dockerfile
gcloud run deploy sentinel-grid \
  --source . \
  --region us-central1 \
  --allow-unauthenticated \
  --set-env-vars NODE_ENV=production \
  --set-secrets MONGODB_URI=MONGODB_URI:latest,SESSION_SECRET=SESSION_SECRET:latest,ADMIN_EMAIL=ADMIN_EMAIL:latest,ADMIN_PASSWORD=ADMIN_PASSWORD:latest,CRON_TOKEN=CRON_TOKEN:latest,OTX_KEY=OTX_KEY:latest,ABUSEIPDB_KEY=ABUSEIPDB_KEY:latest
```
Note the HTTPS service URL printed at the end (e.g., `https://sentinel-grid-xxxxx.a.run.app`). Verify `GET https://YOUR_URL/health` reports `"storageMode": "mongodb"`.

## 4. Schedule Feed Collection (Cloud Scheduler)
```bash
gcloud scheduler jobs create http sentinel-grid-collect \
  --location us-central1 \
  --schedule "0 * * * *" \
  --uri "https://YOUR_CLOUD_RUN_URL/api/collect" \
  --http-method POST \
  --headers "X-Cron-Token=YOUR_CRON_TOKEN"
```
This triggers feed aggregation, ML classification, risk scoring, and deduplicated High alerting every hour.
