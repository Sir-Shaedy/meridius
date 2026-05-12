FROM python:3.11-slim

WORKDIR /app
COPY pyproject.toml requirements.txt README.md ./
COPY src ./src
RUN pip install --no-cache-dir -r requirements.txt && pip install --no-cache-dir .
RUN useradd --create-home --shell /usr/sbin/nologin meridius
USER meridius
ENTRYPOINT ["meridius"]
