FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
COPY static/ static/
# uid 1000 matches the first user on most Linux hosts, so it can write the ./data bind mount
RUN useradd --uid 1000 --no-create-home app && mkdir data && chown app data
USER app
ENV KEYTEST_HOST=0.0.0.0
CMD ["python", "app.py", "serve"]
