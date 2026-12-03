@echo off
title SOM-SCAN Server (http://127.0.0.1:8787)
echo Starting SOM-SCAN backend on http://127.0.0.1:8787 ...
echo Make sure Docker Desktop is running if PostgreSQL fails to start.
echo.
wsl bash -lc "sed -i 's/\r$//' /mnt/c/Users/cxc/projects/agent/scripts/start-dev.sh && chmod +x /mnt/c/Users/cxc/projects/agent/scripts/start-dev.sh && exec /mnt/c/Users/cxc/projects/agent/scripts/start-dev.sh"
pause
