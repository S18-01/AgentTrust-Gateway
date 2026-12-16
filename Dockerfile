FROM python:3.12-slim
RUN useradd --create-home --uid 10001 agenttrust
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn==23.0.0
COPY agenttrust ./agenttrust
COPY policies ./policies
USER agenttrust
ENV AGENTTRUST_POLICY=/app/policies/agents.yaml AGENTTRUST_AUDIT=/home/agenttrust/audit.jsonl
EXPOSE 8099
HEALTHCHECK CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8099/')" || exit 1
CMD ["gunicorn", "-w", "1", "-b", "0.0.0.0:8099", "agenttrust.gateway:create_app()"]
