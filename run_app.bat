@echo off
title WearForensics AI Launcher
echo Starting WearForensics AI Backend (Port 8000)...
start "WearForensics Backend" cmd /k "cd /d D:\PSGR\shivani\backend && .venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
timeout /t 5 /nobreak >nul
echo Starting WearForensics AI Frontend (Port 5179)...
start "WearForensics Frontend" cmd /k "cd /d D:\PSGR\shivani\frontend && npm run dev"
timeout /t 3 /nobreak >nul
start http://localhost:5179
echo Both servers started! Open http://localhost:5179 in your browser.
