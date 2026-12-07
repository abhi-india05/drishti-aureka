.PHONY: lab-up lab-down sign-scope scan bench diff-demo diff-reset test frontend

lab-up:
	docker compose up -d --build

lab-down:
	docker compose --profile diff-demo down

sign-scope:
	docker compose exec drishti-api python -m drishti.cli scope-sign

scan:
	docker compose exec drishti-api python -m drishti.cli scan --mode lab

bench:
	docker compose exec drishti-api python -m drishti.cli bench

diff-demo:
	python scripts/add_forgotten.py add
	docker compose --profile diff-demo up -d
	sleep 6
	docker compose exec drishti-api python -m drishti.cli scan --mode lab

diff-reset:
	python scripts/add_forgotten.py remove
	docker compose --profile diff-demo stop forgotten-uat

test:
	cd backend && pytest -v

frontend:
	cd frontend && npm install && npm run dev
