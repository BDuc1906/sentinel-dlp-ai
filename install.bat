@echo off
REM Cài đặt môi trường (Windows). Cần Python 3.11+ đã thêm vào PATH.
python -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt
echo.
echo Xong. Cai Ollama tai https://ollama.com roi chay:  ollama pull qwen3.5:4b
echo Kiem tra moi truong:  python run_agent.py --check
