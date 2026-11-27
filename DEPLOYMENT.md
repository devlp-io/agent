# SOM-SCAN Cloud Deployment Guide (Firebase + Google Cloud Run + Vercel)

## 1. Architecture Overview

- **Frontend (`web/`)**: Deployed to **Vercel** (Next.js). Communicates with the Go backend via `NEXT_PUBLIC_API_BASE_URL`.
- **Backend (`somscan-server`)**: Deployed to **Google Cloud Run** using `cloudbuild.yaml`. Preserves all SOM-SCAN agent, task execution, PostgreSQL ledger, and tool logic.
- **Authentication**: **Firebase Authentication** (Email/Password + Email Verification + Password Reset). The Go backend verifies Firebase RS256 ID tokens server-side against Google JWKS and enforces roles/credits in PostgreSQL.
- **Database**: PostgreSQL (`ARTEX_PG_DSN`) for authoritative tasks, credit ledger, payments, CLI devices, and audit logs; plus **Firestore** (`firebase.json`, `firestore.rules`, `firestore.indexes.json`) for client-accessible profile/metadata projections.

---

## 2. Google Cloud & Firebase Prerequisites

If your Google Cloud account has not yet accepted Google Cloud Terms of Service or linked a billing account:

1. Open [Google Cloud Console](https://console.cloud.google.com/) signed in as your project owner account and accept the Terms of Service.
2. Create or link a **Billing Account** in **Billing**.
3. Create the GCP project (for example `somscan-platform`) and link Firebase to it in the [Firebase Console](https://console.firebase.google.com/).
4. Enable **Firebase Authentication -> Email/Password** and add your Vercel domain(s) under **Authentication -> Settings -> Authorized domains**.

Then enable required APIs and deploy Firestore rules:

```bash
gcloud config set project <PROJECT_ID>
gcloud services enable \
  run.googleapis.com \
  cloudbuild.googleapis.com \
  artifactregistry.googleapis.com \
  secretmanager.googleapis.com \
  firebase.googleapis.com \
  firestore.googleapis.com \
  identitytoolkit.googleapis.com

firebase use <PROJECT_ID>
firebase deploy --only firestore:rules,firestore:indexes
```

---

## 3. Secret Manager & Cloud Run Backend

Store sensitive backend credentials in **Google Secret Manager** (never in `vercel.json`, `cloudbuild.yaml`, or Git):

```bash
gcloud secrets create somscan-pg-dsn --data-file=-
gcloud secrets create somscan-secret-key --data-file=-
gcloud secrets create somscan-stripe-secret --data-file=-
gcloud secrets create somscan-stripe-webhook --data-file=-
```

Create an Artifact Registry repository and submit the build:

```bash
gcloud artifacts repositories create somscan \
  --repository-format=docker \
  --location=us-central1

gcloud builds submit --config cloudbuild.yaml \
  --substitutions=_REGION=us-central1,_REPO=somscan,_SERVICE=somscan-api
```

Set non-secret Cloud Run runtime configuration:

```bash
gcloud run services update somscan-api --region=us-central1 --update-env-vars \
  "FIREBASE_PROJECT_ID=<PROJECT_ID>,SOMSCAN_ADMIN_EMAILS=<admin@domain.com>,SOMSCAN_CORS_ORIGINS=https://<your-app>.vercel.app,SOMSCAN_FRONTEND_URL=https://<your-app>.vercel.app,SOMSCAN_ENFORCE_BILLING=1"
```

---

## 4. Stripe Webhook Configuration

1. In Stripe Dashboard, create a webhook endpoint pointing to:
   `https://<CLOUD_RUN_URL>/api/platform/payments/webhook`
2. Subscribe to `checkout.session.completed` (and `checkout.session.expired` / `payment_intent.payment_failed`).
3. Store the signing secret (`whsec_...`) in `somscan-stripe-webhook` in Secret Manager.

---

## 5. Vercel Frontend Deployment

1. Import the repository into Vercel with **Root Directory** set to `web`.
2. Configure **only** public browser-safe environment variables in Vercel:
   - `NEXT_PUBLIC_API_BASE_URL` = `https://<CLOUD_RUN_URL>`
   - `NEXT_PUBLIC_FIREBASE_API_KEY`
   - `NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN`
   - `NEXT_PUBLIC_FIREBASE_PROJECT_ID`
3. Deploy from the `beta` branch (or run `vercel --prod` from `web/`). Never expose `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `ARTEX_PG_DSN`, or service-account private keys in Vercel.

---

## 6. Remote CLI Usage

Operators can connect their terminal CLI without exposing passwords or server secrets:

```bash
# Option A: Exchange a single-use token generated in the Web UI (/function/devices)
python somscan.py connect --api https://<CLOUD_RUN_URL> --token <ONE_TIME_TOKEN>

# Option B: Authenticate directly with Firebase Email/Password
python somscan.py login --api https://<CLOUD_RUN_URL> --email user@example.com

# Check credit balance & status, list devices, or disconnect
python somscan.py status
python somscan.py devices
python somscan.py logout
```

