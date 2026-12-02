.PHONY: up down test lint benchmark attack-demo

up:
	docker compose up -d --build --wait

down:
	docker compose down

test:
	uv run --all-extras pytest -v

lint:
	uv run ruff check .
	uv run ruff format --check .

benchmark:
	uv run python benchmarks/run_benchmark.py --mode all --output BENCHMARKS.md --json-output benchmarks/results.json

attack-demo:
	uv run python examples/demo_agent.py --auto-deny
