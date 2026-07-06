"""
Windows Service wrapper for SecOps Agent.
Uses pywin32 to register agent.py as a proper Windows Service.
"""

import sys
import logging
import win32serviceutil
import win32service
import win32event
import servicemanager

# Add agent dir to path
sys.path.insert(0, r"C:\secops-agent")

LOG_FILE = r"C:\secops-agent\secops-agent.log"

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)


class SecOpsAgentService(win32serviceutil.ServiceFramework):
    _svc_name_        = "SecOpsAgent"
    _svc_display_name_= "SecOps Monitoring Agent"
    _svc_description_ = "Collects system info, SBOM, ports and pushes to SecOps server"

    def __init__(self, args):
        win32serviceutil.ServiceFramework.__init__(self, args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)
        self._running   = True

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.stop_event)
        self._running = False
        logging.info("Service stop requested")

    def SvcDoRun(self):
        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STARTED,
            (self._svc_name_, ""),
        )
        self.ReportServiceStatus(win32service.SERVICE_RUNNING)
        logging.info("SecOps Agent service started")
        try:
            self._run_agent()
        except Exception:
            logging.exception("Fatal service error")
            raise

    def _run_agent(self):
        # Import agent functions
        from agent import load_config, run_scan
        config = load_config()

        while self._running:
            try:
                run_scan(config)
            except Exception as e:
                logging.error(f"Scan error: {e}")

            wait_ms = int(config.get("scan_interval", 300)) * 1000
            if win32event.WaitForSingleObject(self.stop_event, wait_ms) == win32event.WAIT_OBJECT_0:
                break

        logging.info("SecOps Agent service stopped")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(SecOpsAgentService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(SecOpsAgentService)
