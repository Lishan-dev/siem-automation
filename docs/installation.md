# Installation

## Requirements
- Python 3.12+
- (Optional) Docker + Docker Compose
- (Optional) PostgreSQL 14+ for production deployments; SQLite is used by default and requires no setup.

## Local installation

```bash
git clone https://github.com/<your-org>/python-siem.git
cd python-siem
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env` and set a real `SIEM_API_SECRET_KEY` and `SIEM_API_KEYS`:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

## Initialize and run

```bash
python -m siem serve
```

This creates `data/siem.db` (SQLite) on first run and starts the API on `http://127.0.0.1:8000`. Visit `http://127.0.0.1:8000/docs` for interactive API documentation, or `http://127.0.0.1:8000/dashboard` for the summary dashboard.

## Generate and load sample data

```bash
python scripts/generate_test_logs.py --seed 42
python scripts/seed_database.py
python -m siem alerts list
```

## PostgreSQL (production)

```bash
pip install -e ".[postgres]"
export SIEM_DATABASE_URL="postgresql+psycopg2://siem_user:changeme@localhost:5432/siem"
python -m siem serve
```

## Docker

```bash
cp .env.example .env   # edit with real secrets
docker compose up --build
```

See the main `README.md` for details on exposed ports and how to change them.
