# Backup and Restore (MongoDB Atlas)

## Automated Atlas Backups
- On **M10+** dedicated clusters, enable Continuous Cloud Backup in MongoDB Atlas (**Cluster → Backup**).
- On **M0** free clusters, run scheduled `mongodump` exports using GitHub Actions or a Cloud Run Job.

## Manual Logical Backup (`mongodump`)
```bash
mongodump --uri="$MONGODB_URI" --archive="sentinel-grid-$(date +%Y%m%d).gz" --gzip
```
Store backup archives encrypted in Google Cloud Storage with restricted IAM access.

## Restore (`mongorestore`)
```bash
mongorestore --uri="$MONGODB_URI" --archive="sentinel-grid-YYYYMMDD.gz" --gzip --drop
```
After restoring, call `GET /health` and sign in to verify indicators, alerts, and the active ML model state are present.
