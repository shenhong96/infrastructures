@echo off
rem Keep the API on loopback only.
rem ponytail: log grows unbounded; rotate if it ever gets big (one line per request + llama-server output)
D:\llm\bin\llama-swap.exe --config D:\llm\config.yaml --listen 127.0.0.1:1234 --watch-config >> D:\llm\logs\llama-swap.log 2>&1
