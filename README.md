# Darkshield AI

AI Lab prototype for security log anomaly detection and threat triage. It ingests CSV logs, scores suspicious events with scikit-learn Isolation Forest, stores the results, and presents alerts in a React dashboard. This is a learning prototype, not a network protection product.

## Stack
- Python 3.10+, FastAPI, scikit-learn, pandas, SQLAlchemy
- PostgreSQL for Docker deployments (SQLite is the convenient local default)
- React + Vite

## Run locally
1. Backend: `cd backend`, create/activate a virtual environment, then `pip install -r requirements.txt`.
2. Start API: `uvicorn app.main:app --reload` (API docs at http://localhost:8000/docs).
3. Frontend in another terminal: `cd frontend`, `npm install`, `npm run dev` (http://localhost:5173).
4. Click **Load demo data** or upload a CSV. CSV columns `timestamp`, `source_ip`, `event_type`, `failed_attempts`, `bytes_sent`, `port`, and `status` are supported; missing columns receive safe defaults.

If the API is unavailable, the dashboard shows clearly labeled illustrative offline preview data. Preview scores are display examples, not live model output.\n\n## PostgreSQL with Docker
Run `docker compose up --build`. The app is at http://localhost:5173 and API at http://localhost:8000. Data persists in the `postgres_data` volume.

## Model and scoring
Isolation Forest learns the batch's feature distribution and flags outliers. A transparent threat score combines anomaly rank and log signals, mapped to Low, Medium, High, or Critical. It is a prototype heuristic; labels and scores need validation against a real labeled dataset. `/api/metrics` exposes precision, recall, F1, and false alarm rate when labeled test outcomes are present. No response action is executed automatically.

## API
- `GET /api/health`, `GET /api/summary`, `GET /api/alerts`
- `POST /api/ingest/demo`, `POST /api/ingest/csv`
- `GET /api/metrics`

## Next project steps
Replace the synthetic demo with a permitted public dataset, define a labeled train/test split, calibrate score thresholds, and record model metrics. Keep sample data anonymized. The proposal leaves dataset selection and numeric acceptance targets open.
