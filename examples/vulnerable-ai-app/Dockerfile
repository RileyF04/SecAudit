# INTENTIONALLY VULNERABLE DEMO
FROM python:latest
ENV OPENAI_API_KEY=sk-proj-DEMOonlyNotARealKey00aaBBccDDeeFFggHHiiJJkk
WORKDIR /app
COPY . .
RUN pip install -r requirements.txt
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0"]
