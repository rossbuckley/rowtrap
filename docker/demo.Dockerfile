# Playground client: runs the unmodified SQLAlchemy ORM endpoint from tests/orm_benchmark.py.
FROM python:3.12-slim
RUN pip install --no-cache-dir "psycopg[binary]==3.3.10" "sqlalchemy==2.1.10"
WORKDIR /app
COPY tests/orm_benchmark.py docker/demo.py ./
CMD ["python", "-u", "demo.py"]
