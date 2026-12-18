// ============================================================
// report.js - "Generate SOC Report" button on the investigation page
//
// Sends a POST to Flask, which asks Qwen (Ollama) to write the report.
// Qwen can take a minute or more on a CPU, so we show a running timer,
// then reload the page to display the saved report.
// ============================================================

const reportButton = document.getElementById("generateReport");
const reportStatus = document.getElementById("reportStatus");

if (reportButton) {
    reportButton.addEventListener("click", async () => {
        reportButton.disabled = true;

        // Show elapsed seconds so the analyst knows it's still working
        let seconds = 0;
        reportStatus.textContent = "Qwen is writing the report... 0 s";
        const timer = setInterval(() => {
            seconds += 1;
            reportStatus.textContent = `Qwen is writing the report... ${seconds} s`;
        }, 1000);

        try {
            const response = await fetch(reportButton.dataset.url, { method: "POST" });
            const result = await response.json();

            if (result.ok) {
                reportStatus.textContent = `Done in ${result.seconds} s. Loading report...`;
                window.location.reload();          // show the saved report
            } else {
                reportStatus.textContent = "Error: " + result.error;
                reportButton.disabled = false;
            }
        } catch (e) {
            reportStatus.textContent = "Error: could not reach the dashboard server.";
            reportButton.disabled = false;
        } finally {
            clearInterval(timer);
        }
    });
}