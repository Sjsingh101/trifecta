run:
	python3 -m app.server

api:
	uvicorn app.main:app --port 8000

test:
	python3 -m unittest discover -s tests -v

leaderboard:
	python3 scripts/scan_public.py
