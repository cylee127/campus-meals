FROM python:3.13.9-slim-bookworm AS base
WORKDIR /srv
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt

FROM base AS runtime
COPY app/ app/
USER 65534:65534
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--threads", "4", "app:create_app()"]

FROM base AS checks
COPY requirements-dev.txt pyproject.toml ./
RUN python -m pip install --no-cache-dir -r requirements-dev.txt
COPY app/ app/
COPY tests/ tests/
COPY scenarios/ scenarios/
COPY deploy/p7/vip/ deploy/p7/vip/
COPY deploy/p4/ deploy/p4/
COPY deploy/p5/ deploy/p5/
COPY deploy/p6/ deploy/p6/
COPY deploy/p8/ deploy/p8/
COPY deploy/p7/ deploy/p7/
COPY recovery/ recovery/
COPY terraform/templates/ terraform/templates/
COPY scripts/ scripts/
COPY deploy/remote/ deploy/remote/
COPY deploy/maintenance/ deploy/maintenance/
CMD ["sh", "scripts/check-python.sh"]
