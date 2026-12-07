.PHONY: install lint typecheck test run redteam
install:
	python -m pip install -e '.[dev]'
lint:
	ruff check src
typecheck:
	mypy src/agentguard
test:
	pytest --cov=agentguard --cov-report=term-missing
run:
	uvicorn agentguard.api.app:create_app --factory --reload
redteam:
	python -m agentguard.cli redteam run --output redteam
