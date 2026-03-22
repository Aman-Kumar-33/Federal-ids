// static/js/dashboard.js
const dropzone = document.getElementById("dropzone");
const fileInput = document.getElementById("fileInput");
const terminal = document.getElementById("terminal");
let currentChart = null;

// Handle Drag and Drop
dropzone.addEventListener("click", () => fileInput.click());
dropzone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropzone.classList.add("dragover");
});
dropzone.addEventListener("dragleave", () =>
  dropzone.classList.remove("dragover"),
);
dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0]);
});
fileInput.addEventListener("change", (e) => {
  if (e.target.files.length) handleFile(e.target.files[0]);
});

function log(msg) {
  terminal.innerHTML += `> ${msg}<br>`;
  terminal.scrollTop = terminal.scrollHeight;
}

function handleFile(file) {
  log(`Ingesting file: ${file.name}`);
  log("Initiating Federated IDS pipeline...");

  const formData = new FormData();
  formData.append("file", file);

  fetch("/api/analyze", { method: "POST", body: formData })
    .then((response) => response.json())
    .then((data) => {
      log("Analysis complete. Rendering XAI data.");
      updateDashboard(data);
    })
    .catch((error) => log(`<span style="color:red">Error: ${error}</span>`));
}

function updateDashboard(data) {
  // 1. Update Score
  const scoreEl = document.getElementById("threatScore");
  const statusEl = document.getElementById("threatStatus");

  scoreEl.innerText = `${data.threat_probability}%`;
  if (data.status === "threat_detected") {
    scoreEl.style.color = "#ff003c";
    statusEl.innerText = "STATUS: CRITICAL ANOMALY";
    statusEl.style.color = "#ff003c";
  } else {
    scoreEl.style.color = "#00ff41";
    statusEl.innerText = "STATUS: BENIGN";
    statusEl.style.color = "#00ff41";
  }

  // 2. Render Chart.js Graph (XAI)
  const ctx = document.getElementById("xaiChart").getContext("2d");
  if (currentChart) currentChart.destroy();

  currentChart = new Chart(ctx, {
    type: "bar",
    data: {
      labels: data.top_features,
      datasets: [
        {
          label: "Captum Attribution Score",
          data: data.feature_scores,
          backgroundColor:
            data.status === "threat_detected"
              ? "rgba(255, 0, 60, 0.6)"
              : "rgba(0, 240, 255, 0.6)",
          borderColor:
            data.status === "threat_detected" ? "#ff003c" : "#00f0ff",
          borderWidth: 1,
        },
      ],
    },
    options: {
      indexAxis: "y", // Makes it horizontal
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        x: { grid: { color: "#333" }, ticks: { color: "#ccc" } },
        y: {
          grid: { display: false },
          ticks: { color: "#ccc", font: { family: "monospace" } },
        },
      },
      plugins: { legend: { labels: { color: "#ccc" } } },
    },
  });

  // 3. Display LLM Report with typewriter effect
  const alertBox = document.getElementById("llmAlert");
  const llmText = document.getElementById("llmText");

  alertBox.style.display = "block";
  alertBox.style.borderColor =
    data.status === "threat_detected" ? "#ff003c" : "#00ff41";
  alertBox.style.background =
    data.status === "threat_detected"
      ? "rgba(255, 0, 60, 0.1)"
      : "rgba(0, 255, 65, 0.1)";

  llmText.innerText = "";
  let i = 0;
  const txt = data.llm_alert;

  // Typewriter effect function
  function typeWriter() {
    if (i < txt.length) {
      llmText.innerHTML += txt.charAt(i);
      i++;
      setTimeout(typeWriter, 15); // typing speed
    }
  }
  typeWriter();
}
