
// =============================================
// CYBERSLEUTH - FRONTEND JAVASCRIPT
// =============================================

const API_URL = "http://127.0.0.1:5000";

let evidenceRecords = [];
let investigationRecords = [];


// =============================================
// COMMON HELPER FUNCTIONS
// =============================================

function getElement(id) {
    return document.getElementById(id);
}


function showMessage(id, message, success = true) {
    const element = getElement(id);

    if (!element) return;

    element.textContent = message;
    element.style.color = success ? "#22c55e" : "#ef4444";
}


function createCell(row, value) {
    const cell = document.createElement("td");

    cell.textContent = value ?? "-";
    row.appendChild(cell);

    return cell;
}


async function fetchJSON(url, options = {}) {
    const response = await fetch(url, options);

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
        throw new Error(
            data.error || `Request failed: ${response.status}`
        );
    }

    return data;
}


function createHistoryTable(headers, records, getValues) {
    const table = document.createElement("table");

    table.style.width = "100%";
    table.style.borderCollapse = "collapse";
    table.style.marginTop = "15px";

    const headerRow = document.createElement("tr");

    headers.forEach(header => {
        const th = document.createElement("th");

        th.textContent = header;
        th.style.padding = "12px";
        th.style.textAlign = "left";
        th.style.background = "#1e293b";
        th.style.color = "#7dd3fc";
        th.style.borderBottom = "1px solid #475569";

        headerRow.appendChild(th);
    });

    table.appendChild(headerRow);

    records.forEach(record => {
        const row = document.createElement("tr");

        getValues(record).forEach((value, index) => {
            const cell = document.createElement("td");

            cell.textContent = value ?? "-";
            cell.style.padding = "12px";
            cell.style.borderBottom = "1px solid #334155";
            cell.style.verticalAlign = "top";
            cell.style.overflowWrap = "anywhere";

            if (headers[index] === "New Status") {
                cell.style.color = "#38bdf8";
                cell.style.fontWeight = "bold";
            }

            row.appendChild(cell);
        });

        table.appendChild(row);
    });

    return table;
}


// =============================================
// DAY 5: DASHBOARD DATA
// =============================================

async function loadDashboard() {
    try {
        const data = await fetchJSON(`${API_URL}/api/dashboard`);

        const total = getElement("total-events");
        const normal = getElement("normal-events");
        const anomalies = getElement("anomaly-events");

        if (total) total.textContent = data.total_events ?? 0;
        if (normal) normal.textContent = data.normal_events ?? 0;
        if (anomalies) anomalies.textContent = data.anomalous_events ?? 0;

    } catch (error) {
        console.error("Dashboard error:", error);
    }
}


// =============================================
// DAY 5: ANOMALY DETECTION
// =============================================

async function loadAnomalies() {
    try {
        const data = await fetchJSON(`${API_URL}/api/anomalies`);

        const table = getElement("anomaly-table");

        if (!table) return;

        table.innerHTML = "";

        if (!Array.isArray(data) || data.length === 0) {
            const row = table.insertRow();
            const cell = row.insertCell();

            cell.colSpan = 6;
            cell.textContent = "No anomalies found.";

            return;
        }

        data.forEach(event => {
            const row = table.insertRow();

            createCell(row, event.event_id);
            createCell(row, event.username);
            createCell(row, event.event_type);
            createCell(row, event.source_ip);
            createCell(row, event.device);

            createCell(
                row,
                event.analysis || event.reason || "Anomaly"
            );
        });

    } catch (error) {
        console.error("Anomaly loading error:", error);
    }
}


// =============================================
// DAY 12: CSV FILE UPLOAD
// =============================================

async function uploadLogs() {
    const fileInput = getElement("csv-file");

    if (!fileInput || !fileInput.files.length) {
        showMessage(
            "upload-message",
            "Please select a CSV file.",
            false
        );
        return;
    }

    const file = fileInput.files[0];

    if (!file.name.toLowerCase().endsWith(".csv")) {
        showMessage(
            "upload-message",
            "Only CSV files are allowed.",
            false
        );
        return;
    }

    const button = getElement("upload-button");

    if (button) {
        button.disabled = true;
        button.textContent = "Uploading...";
    }

    try {
        const formData = new FormData();
        formData.append("file", file);

        const uploadData = await fetchJSON(
            `${API_URL}/api/upload`,
            {
                method: "POST",
                body: formData
            }
        );

        const savedFilename =
            uploadData.saved_file ||
            uploadData.filename ||
            uploadData.file_name;

        if (!savedFilename) {
            throw new Error(
                "Upload succeeded but the saved filename was not returned."
            );
        }

        showMessage(
            "upload-message",
            "File uploaded successfully! Starting AI analysis..."
        );

        const analysisData = await fetchJSON(
            `${API_URL}/api/analyze-upload`,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    filename: savedFilename,
                    saved_file: savedFilename
                })
            }
        );

        displayUploadedResults(analysisData.results);

        showMessage(
            "upload-message",
            "Upload and AI analysis completed successfully!"
        );

    } catch (error) {
        showMessage("upload-message", error.message, false);
        console.error("Upload error:", error);

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Upload and Analyze";
        }
    }
}


// =============================================
// DAY 13: DISPLAY UPLOADED AI RESULTS
// =============================================

function displayUploadedResults(results) {
    const resultContainer = getElement("uploaded-results");
    const table = getElement("uploaded-anomaly-table");

    if (!resultContainer || !table) return;

    resultContainer.style.display = "block";

    let records = [];

    if (Array.isArray(results)) {
        records = results;
    } else if (Array.isArray(results?.results)) {
        records = results.results;
    } else if (Array.isArray(results?.anomalies)) {
        records = results.anomalies;
    } else if (Array.isArray(results?.records)) {
        records = results.records;
    }

    table.innerHTML = "";

    let normalCount = 0;
    let anomalyCount = 0;

    records.forEach(event => {
        const prediction = Number(event.prediction);

        const isAnomaly =
            prediction === -1 ||
            event.analysis === "Anomaly - Investigate" ||
            event.analysis === "Anomaly";

        if (isAnomaly) {
            anomalyCount++;
        } else {
            normalCount++;
        }

        const row = table.insertRow();

        createCell(row, event.event_id);
        createCell(row, event.username);
        createCell(row, event.event_type);
        createCell(row, event.source_ip);
        createCell(row, event.device);

        createCell(
            row,
            event.analysis ||
            event.reason ||
            (isAnomaly ? "Anomaly" : "Normal")
        );
    });

    if (!records.length) {
        const row = table.insertRow();
        const cell = row.insertCell();

        cell.colSpan = 6;
        cell.textContent =
            "No individual records were returned by the AI analysis.";
    }

    const total = getElement("uploaded-total");
    const normal = getElement("uploaded-normal");
    const anomalies = getElement("uploaded-anomalies");

    if (total) {
        total.textContent = results?.total_records ?? records.length;
    }

    if (normal) {
        normal.textContent = results?.normal_count ?? normalCount;
    }

    if (anomalies) {
        anomalies.textContent = results?.anomaly_count ?? anomalyCount;
    }
}


// =============================================
// DAY 15 + DAY 31: INVESTIGATION MANAGEMENT
// =============================================

async function loadInvestigations() {
    await searchInvestigations();
}


// =============================================
// DAY 31: SEARCH, FILTER AND SORT INVESTIGATIONS
// =============================================

async function searchInvestigations() {
    const searchInput = getElement("investigation-search");
    const severityInput = getElement("investigation-severity-filter");
    const statusInput = getElement("investigation-status-filter");
    const sortInput = getElement("investigation-sort");

    if (!searchInput || !severityInput || !statusInput || !sortInput) {
        console.error("Investigation search controls are missing.");
        return;
    }

    const search = searchInput.value.trim();
    const severity = severityInput.value;
    const status = statusInput.value;
    const sort = sortInput.value;

    const button = getElement("search-investigations-button");

    if (button) {
        button.disabled = true;
        button.textContent = "Searching...";
    }

    try {
        const params = new URLSearchParams();

        if (search) params.append("q", search);
        if (severity && severity !== "All") {
            params.append("severity", severity);
        }
        if (status && status !== "All") {
            params.append("status", status);
        }
        if (sort) params.append("sort", sort);

        const data = await fetchJSON(
            `${API_URL}/api/investigations?${params.toString()}`
        );

        investigationRecords =
            Array.isArray(data.investigations)
                ? data.investigations
                : [];

        displayInvestigations(investigationRecords);

        showMessage(
            "investigation-search-message",
            `${data.total_results ?? investigationRecords.length} investigation record(s) found.`
        );

    } catch (error) {
        console.error("Investigation search error:", error);

        showMessage(
            "investigation-search-message",
            "Unable to load investigations: " + error.message,
            false
        );

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Search";
        }
    }
}


// =============================================
// DAY 31: DISPLAY INVESTIGATION RECORDS
// =============================================

function displayInvestigations(records) {
    const container = getElement("investigations-container");

    if (!container) return;

    container.innerHTML = "";

    if (!records || records.length === 0) {
        container.textContent = "No matching investigation records found.";
        return;
    }

    records.forEach(event => {
        const card = document.createElement("div");
        card.className = "investigation-card";

        const heading = document.createElement("h3");
        heading.textContent = `Event #${event.event_id}`;

        const details = document.createElement("p");
        details.textContent =
            `User: ${event.username || "-"} | Event: ${event.event_type || "-"} | IP: ${event.source_ip || "-"}`;

        const timestamp = document.createElement("p");
        timestamp.textContent = `Event Time: ${event.timestamp || "-"}`;

        const severity = document.createElement("p");
        severity.textContent = `Severity: ${event.severity || "Medium"}`;

        const reason = document.createElement("p");
        reason.textContent = `Reason: ${event.reason || "-"}`;

        const statusLabel = document.createElement("label");
        statusLabel.textContent = "Investigation Status";

        const statusSelect = document.createElement("select");
        statusSelect.id = `status-${event.event_id}`;

        ["Pending", "Under Investigation", "Resolved"].forEach(status => {
            const option = document.createElement("option");
            option.value = status;
            option.textContent = status;
            statusSelect.appendChild(option);
        });

        statusSelect.value = event.investigation_status || "Pending";

        const notesLabel = document.createElement("label");
        notesLabel.textContent = "Investigation Notes";

        const notes = document.createElement("textarea");
        notes.id = `notes-${event.event_id}`;
        notes.maxLength = 2000;
        notes.placeholder = "Enter investigation notes...";
        notes.value = event.notes || "";

        const saveButton = document.createElement("button");
        saveButton.textContent = "Save Investigation";
        saveButton.type = "button";
        saveButton.addEventListener("click", () => {
            saveInvestigation(event.event_id);
        });

        const historyButton = document.createElement("button");
        historyButton.textContent = "View Investigation History";
        historyButton.type = "button";
        historyButton.style.marginLeft = "8px";
        historyButton.style.marginTop = "8px";
        historyButton.addEventListener("click", () => {
            viewInvestigationHistory(event.event_id, historyButton);
        });

        const reportButton = document.createElement("button");
        reportButton.textContent = "Download Investigation Report";
        reportButton.type = "button";
        reportButton.style.marginLeft = "8px";
        reportButton.style.marginTop = "8px";
        reportButton.addEventListener("click", () => {
            downloadInvestigationReport(event.event_id, reportButton);
        });

        [
            heading, details, timestamp, severity, reason,
            statusLabel, statusSelect, notesLabel, notes,
            saveButton, historyButton, reportButton
        ].forEach(element => card.appendChild(element));

        const message = document.createElement("p");
        message.id = `investigation-message-${event.event_id}`;
        card.appendChild(message);

        container.appendChild(card);
    });
}


// =============================================
// DAY 31: CLEAR INVESTIGATION FILTERS
// =============================================

async function clearInvestigationSearch() {
    const search = getElement("investigation-search");
    const severity = getElement("investigation-severity-filter");
    const status = getElement("investigation-status-filter");
    const sort = getElement("investigation-sort");

    if (search) search.value = "";
    if (severity) severity.value = "All";
    if (status) status.value = "All";
    if (sort) sort.value = "newest";

    await searchInvestigations();

    showMessage(
        "investigation-search-message",
        "All investigation records are displayed."
    );
}


// =============================================
// DAY 15: SAVE INVESTIGATION
// =============================================

async function saveInvestigation(eventId) {
    const statusElement = getElement(`status-${eventId}`);
    const notesElement = getElement(`notes-${eventId}`);

    if (!statusElement || !notesElement) return;

    try {
        await fetchJSON(
            `${API_URL}/api/investigations/${eventId}`,
            {
                method: "PUT",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    status: statusElement.value,
                    notes: notesElement.value
                })
            }
        );

        showMessage(
            `investigation-message-${eventId}`,
            "Investigation saved successfully!"
        );

        await loadInvestigationAnalytics();
        await searchInvestigations();

    } catch (error) {
        showMessage(
            `investigation-message-${eventId}`,
            error.message,
            false
        );
    }
}


// =============================================
// DAY 29: VIEW INVESTIGATION ACTIVITY HISTORY
// =============================================

async function viewInvestigationHistory(eventId, button) {
    if (button) {
        button.disabled = true;
        button.textContent = "Loading History...";
    }

    try {
        const data = await fetchJSON(
            `${API_URL}/api/investigations/${eventId}/history`
        );

        displayInvestigationHistory(data);

    } catch (error) {
        alert("Unable to load investigation history:\n" + error.message);

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "View Investigation History";
        }
    }
}


function displayInvestigationHistory(data) {
    const container = getElement("investigation-history-container");

    if (!container) return;

    container.innerHTML = "";

    const heading = document.createElement("h3");
    heading.textContent =
        `Investigation History - Event #${data.event?.event_id ?? "-"}`;
    container.appendChild(heading);

    const eventDetails = document.createElement("p");
    eventDetails.textContent =
        `User: ${data.event?.username || "-"} | Event: ${data.event?.event_type || "-"} | IP: ${data.event?.source_ip || "-"}`;
    container.appendChild(eventDetails);

    const total = document.createElement("p");
    total.textContent = `Total Recorded Activities: ${data.total_activities ?? 0}`;
    total.style.fontWeight = "bold";
    container.appendChild(total);

    const history = Array.isArray(data.history) ? data.history : [];

    if (!history.length) {
        const emptyMessage = document.createElement("p");
        emptyMessage.textContent = "No investigation activity has been recorded yet.";
        container.appendChild(emptyMessage);
    } else {
        container.appendChild(
            createHistoryTable(
                [
                    "History ID", "Previous Status", "New Status",
                    "Previous Severity", "New Severity",
                    "Previous Notes", "New Notes", "Changed At"
                ],
                history,
                record => [
                    record.history_id,
                    record.previous_status,
                    record.new_status,
                    record.previous_severity,
                    record.new_severity,
                    record.previous_notes,
                    record.new_notes,
                    record.changed_at
                        ? new Date(record.changed_at).toLocaleString()
                        : "-"
                ]
            )
        );
    }

    const closeButton = document.createElement("button");
    closeButton.textContent = "Close Investigation History";
    closeButton.type = "button";
    closeButton.style.marginTop = "18px";
    closeButton.addEventListener("click", () => {
        container.innerHTML =
            '<p>Select "View Investigation History" on an investigation card to see its activity records.</p>';
    });

    container.appendChild(closeButton);

    container.scrollIntoView({ behavior: "smooth", block: "start" });
}


// =============================================
// DAY 30: DOWNLOAD INVESTIGATION REPORT
// =============================================

async function downloadInvestigationReport(eventId, button) {
    if (button) {
        button.disabled = true;
        button.textContent = "Generating Report...";
    }

    try {
        const response = await fetch(
            `${API_URL}/api/investigations/${eventId}/report`
        );

        if (!response.ok) {
            const errorData = await response.json().catch(() => ({}));
            throw new Error(errorData.error || "Unable to generate investigation report.");
        }

        const blob = await response.blob();
        const downloadUrl = window.URL.createObjectURL(blob);

        const link = document.createElement("a");
        link.href = downloadUrl;
        link.download = `CyberSleuth_Investigation_Report_Event_${eventId}.pdf`;

        document.body.appendChild(link);
        link.click();
        link.remove();

        setTimeout(() => window.URL.revokeObjectURL(downloadUrl), 1000);

    } catch (error) {
        alert("Investigation report download failed:\n" + error.message);

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Download Investigation Report";
        }
    }
}


// =============================================
// DAY 16: REGISTER DIGITAL EVIDENCE
// =============================================

async function registerEvidence() {
    const name = getElement("evidence-name")?.value.trim();
    const type = getElement("evidence-type")?.value;
    const description = getElement("evidence-description")?.value.trim();

    const fileInput = getElement("evidence-file");
    const file = fileInput?.files[0];

    if (!name) {
        showMessage("evidence-message", "Please enter an evidence name.", false);
        return;
    }

    if (!file) {
        showMessage("evidence-message", "Please select an evidence file.", false);
        return;
    }

    const formData = new FormData();

    formData.append("evidence_name", name);
    formData.append("evidence_type", type);
    formData.append("description", description);
    formData.append("file", file);

    const button = getElement("register-evidence-button");

    if (button) {
        button.disabled = true;
        button.textContent = "Registering...";
    }

    try {
        const data = await fetchJSON(
            `${API_URL}/api/evidence`,
            {
                method: "POST",
                body: formData
            }
        );

        showMessage("evidence-message", `${data.evidence_code} registered successfully!`);

        getElement("evidence-name").value = "";
        getElement("evidence-description").value = "";
        fileInput.value = "";

        await loadEvidence();

    } catch (error) {
        showMessage("evidence-message", error.message, false);

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Register Evidence";
        }
    }
}


// =============================================
// DAY 22: EVIDENCE DASHBOARD STATISTICS
// FIXED: SAFE HTML ELEMENT CHECKING
// =============================================

function updateEvidenceStatistics(records) {

    const counts = {
        "Security Log": 0,
        "CSV File": 0,
        "System File": 0,
        "Network Log": 0,
        "Other": 0
    };

    records.forEach(record => {

        const type = String(record.evidence_type || "").trim();

        if (Object.prototype.hasOwnProperty.call(counts, type)) {
            counts[type]++;
        } else {
            counts["Other"]++;
        }

    });

    const statistics = {
        "total-evidence-count": records.length,
        "security-log-count": counts["Security Log"],
        "csv-file-count": counts["CSV File"],
        "system-file-count": counts["System File"],
        "network-file-count": counts["Network Log"],
        "other-evidence-count": counts["Other"]
    };

    Object.entries(statistics).forEach(([id, value]) => {

        const element = getElement(id);

        if (!element) {
            console.error(
                `Evidence statistics HTML element missing: ${id}`
            );
            return;
        }

        element.textContent = value;

    });

    showMessage(
        "evidence-statistics-message",
        "Evidence statistics updated successfully."
    );
}


// =============================================
// DAY 23: EVIDENCE INTEGRITY DASHBOARD
// =============================================

async function loadIntegrityStatistics() {
    try {
        const data = await fetchJSON(
            `${API_URL}/api/evidence/integrity-summary`
        );

        const total = getElement("integrity-total");
        const verified = getElement("integrity-verified");
        const failed = getElement("integrity-failed");
        const pending = getElement("integrity-pending");

        if (total) total.textContent = data.total_evidence ?? 0;
        if (verified) verified.textContent = data.verified_evidence ?? 0;
        if (failed) failed.textContent = data.failed_checks ?? 0;
        if (pending) pending.textContent = data.pending_verification ?? 0;

        showMessage(
            "integrity-dashboard-message",
            data.message || "Evidence integrity statistics updated successfully."
        );

    } catch (error) {
        console.error("Integrity statistics error:", error);

        showMessage(
            "integrity-dashboard-message",
            "Unable to load integrity statistics: " + error.message,
            false
        );
    }
}


// =============================================
// DAY 32: ADVANCED EVIDENCE SEARCH AND FILTERS
// =============================================

function getEvidenceSearchParameters() {
    const search = getElement("evidence-search-input")?.value.trim() || "";
    const type = getElement("evidence-type-filter")?.value || "all";
    const integrity = getElement("evidence-integrity-filter")?.value || "all";
    const sort = getElement("evidence-sort")?.value || "newest";

    const params = new URLSearchParams();

    if (search) params.append("q", search);
    if (type !== "all") params.append("evidence_type", type);
    if (integrity !== "all") params.append("integrity_status", integrity);
    if (sort) params.append("sort", sort);

    return { params, search, type, integrity, sort };
}


// =============================================
// DAY 32: APPLY COMBINED EVIDENCE FILTERS
// =============================================

async function applyEvidenceFilters() {
    const button = getElement("search-evidence-button");

    if (button) button.disabled = true;

    try {
        const { params, search, type, integrity } =
            getEvidenceSearchParameters();

        const data = await fetchJSON(
            `${API_URL}/api/evidence/search?${params.toString()}`
        );

        const records = Array.isArray(data.results) ? data.results : [];

        displayEvidenceRecords(records);

        const count = data.total_results ?? records.length;

        const filterDescriptions = [];

        if (search) filterDescriptions.push(`search: "${search}"`);
        if (type !== "all") filterDescriptions.push(`type: ${type}`);
        if (integrity !== "all") filterDescriptions.push(`integrity: ${integrity}`);

        const description = filterDescriptions.length
            ? ` Filters: ${filterDescriptions.join(", ")}.`
            : "";

        showMessage(
            "evidence-filter-message",
            `${count} matching evidence record(s) found.${description}`
        );

        showMessage(
            "evidence-search-message",
            `${count} matching evidence record(s) found.`
        );

    } catch (error) {
        console.error("Evidence filtering error:", error);

        showMessage(
            "evidence-filter-message",
            "Unable to filter evidence: " + error.message,
            false
        );

        showMessage("evidence-search-message", error.message, false);

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Search Evidence";
        }
    }
}


// =============================================
// DAY 32: SEARCH EVIDENCE
// =============================================

async function searchEvidence() {
    const searchInput = getElement("evidence-search-input");

    if (!searchInput) return;

    await applyEvidenceFilters();
}


// =============================================
// DAY 32: RESET EVIDENCE CONTROLS
// =============================================

async function resetEvidenceControls() {
    const searchInput = getElement("evidence-search-input");
    const typeFilter = getElement("evidence-type-filter");
    const integrityFilter = getElement("evidence-integrity-filter");
    const sort = getElement("evidence-sort");

    if (searchInput) searchInput.value = "";
    if (typeFilter) typeFilter.value = "all";
    if (integrityFilter) integrityFilter.value = "all";
    if (sort) sort.value = "newest";

    await applyEvidenceFilters();

    showMessage(
        "evidence-search-message",
        "All evidence records are displayed."
    );
}


// =============================================
// DAY 20 + DAY 32: CLEAR EVIDENCE SEARCH
// =============================================

async function clearEvidenceSearch() {
    const searchInput = getElement("evidence-search-input");

    if (searchInput) searchInput.value = "";

    await applyEvidenceFilters();

    showMessage(
        "evidence-search-message",
        "Search cleared. Current filters are applied."
    );
}


// =============================================
// DAY 16 + DAY 22: LOAD REGISTERED EVIDENCE
// =============================================

async function loadEvidence() {
    const table = getElement("evidence-table");

    try {
        const records = await fetchJSON(`${API_URL}/api/evidence`);

        evidenceRecords = Array.isArray(records) ? records : [];

        updateEvidenceStatistics(evidenceRecords);

        await applyEvidenceFilters();

    } catch (error) {
        console.error("Evidence loading error:", error);

        if (table) {
            table.innerHTML = "";

            const row = table.insertRow();
            const cell = row.insertCell();

            cell.colSpan = 8;
            cell.textContent = "Unable to load evidence records.";
        }

        showMessage(
            "evidence-statistics-message",
            "Unable to load evidence statistics: " + error.message,
            false
        );
    }
}


// =============================================
// DAY 16 + DAY 17 + DAY 18 + DAY 19 + DAY 25
// + DAY 34 + DAY 35 + DAY 36: DISPLAY EVIDENCE
// =============================================

function displayEvidenceRecords(records) {
    const table = getElement("evidence-table");

    if (!table) return;

    table.innerHTML = "";

    if (!records || !records.length) {
        const row = table.insertRow();
        const cell = row.insertCell();

        cell.colSpan = 8;
        cell.textContent = "No matching evidence records found.";

        return;
    }

    records.forEach(record => {
        const row = table.insertRow();

        createCell(
            row,
            record.evidence_code ||
            `EVD-${String(record.evidence_id).padStart(5, "0")}`
        );

        createCell(row, record.evidence_name);
        createCell(row, record.original_filename || "-");
        createCell(row, record.evidence_type);

        const hashCell = createCell(row, record.sha256_hash);
        hashCell.className = "hash-cell";

        createCell(
            row,
            record.registered_at
                ? new Date(record.registered_at).toLocaleString()
                : "-"
        );

        const integrityCell = createCell(
            row,
            record.integrity_status || "Pending"
        );

        integrityCell.style.fontWeight = "bold";

        const integrityStatus =
            String(record.integrity_status || "Pending").toLowerCase();

        if (integrityStatus === "verified") {
            integrityCell.style.color = "#22c55e";
        } else if (integrityStatus === "failed") {
            integrityCell.style.color = "#ef4444";
        } else {
            integrityCell.style.color = "#facc15";
        }

        const actionCell = row.insertCell();

        const verifyButton = document.createElement("button");
        verifyButton.textContent = "Verify Integrity";
        verifyButton.type = "button";
        verifyButton.addEventListener("click", () => {
            verifyEvidence(record.evidence_id);
        });

        const compareButton = document.createElement("button");
        compareButton.textContent = "Compare Hash";
        compareButton.type = "button";
        compareButton.style.marginLeft = "8px";
        compareButton.style.marginTop = "8px";
        compareButton.addEventListener("click", () => {
            compareEvidenceHash(record.evidence_id, compareButton);
        });

        const analyzeButton = document.createElement("button");
        analyzeButton.textContent = "Analyze Metadata";
        analyzeButton.type = "button";
        analyzeButton.style.marginLeft = "8px";
        analyzeButton.addEventListener("click", () => {
            analyzeEvidenceMetadata(record.evidence_id, analyzeButton);
        });

        const historyButton = document.createElement("button");
        historyButton.textContent = "View Custody History";
        historyButton.type = "button";
        historyButton.style.marginLeft = "8px";
        historyButton.style.marginTop = "8px";
        historyButton.addEventListener("click", () => {
            viewEvidenceHistory(record.evidence_id, historyButton);
        });

        const reportButton = document.createElement("button");
        reportButton.textContent = "Download Custody Report";
        reportButton.type = "button";
        reportButton.style.marginLeft = "8px";
        reportButton.style.marginTop = "8px";
        reportButton.addEventListener("click", () => {
            downloadCustodyReport(record.evidence_id, reportButton);
        });

        const integrityHistoryButton = document.createElement("button");
        integrityHistoryButton.textContent = "View Integrity History";
        integrityHistoryButton.type = "button";
        integrityHistoryButton.style.marginLeft = "8px";
        integrityHistoryButton.style.marginTop = "8px";
        integrityHistoryButton.addEventListener("click", () => {
            viewIntegrityHistory(record.evidence_id, integrityHistoryButton);
        });

        const auditButton = document.createElement("button");
        auditButton.textContent = "View Activity Audit";
        auditButton.type = "button";
        auditButton.style.marginLeft = "8px";
        auditButton.style.marginTop = "8px";
        auditButton.addEventListener("click", () => {
            loadEvidenceAudit(record.evidence_id, auditButton);
        });

        const auditReportButton = document.createElement("button");
        auditReportButton.textContent = "Download Audit Report";
        auditReportButton.type = "button";
        auditReportButton.style.marginLeft = "8px";
        auditReportButton.style.marginTop = "8px";
        auditReportButton.addEventListener("click", () => {
            downloadEvidenceAuditReport(record.evidence_id, auditReportButton);
        });

        actionCell.append(
            verifyButton,
            compareButton,
            analyzeButton,
            historyButton,
            reportButton,
            integrityHistoryButton,
            auditButton,
            auditReportButton
        );
    });
}


// =============================================
// DAY 16 + DAY 23: VERIFY EVIDENCE INTEGRITY
// =============================================

async function verifyEvidence(evidenceId) {
    try {
        const data = await fetchJSON(
            `${API_URL}/api/evidence/${evidenceId}/verify`,
            { method: "POST" }
        );

        if (data.verified) {
            alert(
                "INTEGRITY VERIFIED\n\n" +
                data.evidence_name + "\n\n" +
                data.message
            );
        } else {
            alert(
                "INTEGRITY CHECK FAILED\n\n" +
                data.evidence_name + "\n\n" +
                data.message
            );
        }

        await loadIntegrityStatistics();
        await loadEvidence();

    } catch (error) {
        alert("Unable to verify evidence:\n" + error.message);

        await loadIntegrityStatistics();
        await loadEvidence();
    }
}


// =============================================
// DAY 36: COMPARE EVIDENCE HASH
// =============================================

async function compareEvidenceHash(evidenceId, button) {
    if (button) {
        button.disabled = true;
        button.textContent = "Comparing...";
    }

    try {
        const data = await fetchJSON(
            `${API_URL}/api/evidence/${evidenceId}/compare`,
            { method: "POST" }
        );

        const unchanged = data.evidence_unchanged === true;

        const status =
            data.integrity_status || (unchanged ? "Verified" : "Modified");

        const message = [
            "EVIDENCE HASH COMPARISON",
            "",
            `Evidence ID: ${data.evidence_id ?? evidenceId}`,
            `Evidence Code: ${data.evidence_code || "-"}`,
            `Comparison Status: ${status}`,
            "",
            `Original SHA-256: ${data.original_hash || "-"}`,
            "",
            `Current SHA-256: ${data.current_hash || "-"}`,
            "",
            `Algorithm: ${data.comparison_algorithm || "SHA-256"}`,
            `Comparison Time: ${data.comparison_time || "-"}`,
            "",
            data.message || ""
        ].join("\n");

        alert(message);

        showMessage(
            "evidence-audit-message",
            unchanged
                ? "Evidence hash comparison completed. The evidence is unchanged."
                : "Evidence hash comparison completed. The evidence may have been modified.",
            unchanged
        );

        await loadEvidence();

    } catch (error) {
        console.error("Evidence hash comparison error:", error);
        alert("Evidence hash comparison failed:\n" + error.message);

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Compare Hash";
        }
    }
}


// =============================================
// DAY 17: ANALYZE EVIDENCE METADATA
// =============================================

async function analyzeEvidenceMetadata(evidenceId, button) {
    if (button) {
        button.disabled = true;
        button.textContent = "Analyzing...";
    }

    try {
        const data = await fetchJSON(
            `${API_URL}/api/evidence/${evidenceId}/analyze`
        );

        displayEvidenceMetadata(data);

    } catch (error) {
        alert("Evidence metadata analysis failed:\n" + error.message);

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Analyze Metadata";
        }
    }
}


function displayEvidenceMetadata(data) {
    const metadata = data.metadata || {};

    let panel = getElement("evidence-metadata-panel");

    if (!panel) {
        panel = document.createElement("div");

        panel.id = "evidence-metadata-panel";
        panel.style.background = "#111827";
        panel.style.border = "1px solid #334155";
        panel.style.borderRadius = "12px";
        panel.style.padding = "20px";
        panel.style.marginTop = "20px";
        panel.style.color = "#e5e7eb";

        const table = getElement("evidence-table");

        if (table?.closest("table")) {
            table.closest("table").insertAdjacentElement("afterend", panel);
        } else {
            getElement("evidence-table")?.parentElement?.appendChild(panel);
        }
    }

    panel.innerHTML = "";

    const heading = document.createElement("h2");
    heading.textContent = "Evidence Metadata Analysis";
    heading.style.color = "#38bdf8";
    panel.appendChild(heading);

    const evidenceHeading = document.createElement("h3");
    evidenceHeading.textContent =
        `${data.evidence_code || ""} - ${data.evidence_name || ""}`;
    panel.appendChild(evidenceHeading);

    const fields = [
        ["Evidence Type", data.evidence_type],
        ["Description", data.description],
        ["Filename", metadata.filename],
        ["Extension", metadata.extension],
        ["File Size", metadata.readable_size],
        ["File Size (Bytes)", metadata.file_size_bytes],
        ["MIME Type", metadata.mime_type],
        ["SHA-256 Hash", metadata.sha256_hash],
        ["Analysis Timestamp", metadata.analyzed_at],
        ["Analysis Status", metadata.analysis_status]
    ];

    fields.forEach(([label, value]) => {
        const item = document.createElement("p");

        const strong = document.createElement("strong");
        strong.textContent = `${label}: `;

        const span = document.createElement("span");
        span.textContent = value ?? "-";

        item.append(strong, span);
        item.style.marginBottom = "12px";
        item.style.overflowWrap = "anywhere";

        panel.appendChild(item);
    });

    const status = document.createElement("p");
    status.textContent = "Evidence metadata analysis completed successfully.";
    status.style.color = "#22c55e";
    status.style.fontWeight = "bold";
    panel.appendChild(status);

    const closeButton = document.createElement("button");
    closeButton.textContent = "Close Metadata";
    closeButton.type = "button";
    closeButton.style.marginTop = "12px";
    closeButton.addEventListener("click", () => panel.remove());

    panel.appendChild(closeButton);

    panel.scrollIntoView({ behavior: "smooth", block: "start" });
}


// =============================================
// DAY 18: VIEW EVIDENCE CHAIN OF CUSTODY
// =============================================

async function viewEvidenceHistory(evidenceId, button) {
    if (button) {
        button.disabled = true;
        button.textContent = "Loading History...";
    }

    try {
        const data = await fetchJSON(
            `${API_URL}/api/evidence/${evidenceId}/history`
        );

        displayEvidenceHistory(data);

    } catch (error) {
        alert("Unable to load custody history:\n" + error.message);

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "View Custody History";
        }
    }
}


function displayEvidenceHistory(data) {
    let panel = getElement("evidence-history-panel");

    if (!panel) {
        panel = document.createElement("div");

        panel.id = "evidence-history-panel";
        panel.style.background = "#111827";
        panel.style.border = "1px solid #334155";
        panel.style.borderRadius = "12px";
        panel.style.padding = "20px";
        panel.style.marginTop = "20px";
        panel.style.color = "#e5e7eb";
        panel.style.overflowX = "auto";

        const table = getElement("evidence-table");

        if (table?.closest("table")) {
            table.closest("table").insertAdjacentElement("afterend", panel);
        } else {
            getElement("evidence-table")?.parentElement?.appendChild(panel);
        }
    }

    panel.innerHTML = "";

    const heading = document.createElement("h2");
    heading.textContent = "Evidence Chain of Custody";
    heading.style.color = "#38bdf8";
    panel.appendChild(heading);

    const evidenceHeading = document.createElement("h3");
    evidenceHeading.textContent =
        `${data.evidence_code || ""} - ${data.evidence_name || ""}`;
    panel.appendChild(evidenceHeading);

    const total = document.createElement("p");
    total.textContent = `Total Recorded Activities: ${data.total_activities ?? 0}`;
    total.style.fontWeight = "bold";
    panel.appendChild(total);

    if (!Array.isArray(data.custody_history) || !data.custody_history.length) {
        const empty = document.createElement("p");
        empty.textContent = "No custody activities have been recorded yet.";
        panel.appendChild(empty);
    } else {
        panel.appendChild(
            createHistoryTable(
                ["Custody ID", "Activity", "Details", "Performed At"],
                data.custody_history,
                activity => [
                    activity.custody_id,
                    activity.action,
                    activity.details,
                    activity.performed_at
                        ? new Date(activity.performed_at).toLocaleString()
                        : "-"
                ]
            )
        );
    }

    const closeButton = document.createElement("button");
    closeButton.textContent = "Close Custody History";
    closeButton.type = "button";
    closeButton.style.marginTop = "18px";
    closeButton.addEventListener("click", () => panel.remove());

    panel.appendChild(closeButton);

    panel.scrollIntoView({ behavior: "smooth", block: "start" });
}


// =============================================
// DAY 25: VIEW EVIDENCE INTEGRITY HISTORY
// =============================================

async function viewIntegrityHistory(evidenceId, button) {
    if (button) {
        button.disabled = true;
        button.textContent = "Loading Integrity History...";
    }

    try {
        const data = await fetchJSON(
            `${API_URL}/api/evidence/${evidenceId}/integrity-history`
        );

        displayIntegrityHistory(data);

    } catch (error) {
        alert("Unable to load integrity verification history:\n" + error.message);

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "View Integrity History";
        }
    }
}


function displayIntegrityHistory(data) {
    let panel = getElement("integrity-history-panel");

    if (!panel) {
        panel = document.createElement("div");

        panel.id = "integrity-history-panel";
        panel.style.background = "#111827";
        panel.style.border = "1px solid #334155";
        panel.style.borderRadius = "12px";
        panel.style.padding = "20px";
        panel.style.marginTop = "20px";
        panel.style.color = "#e5e7eb";
        panel.style.overflowX = "auto";

        const table = getElement("evidence-table");

        if (table?.closest("table")) {
            table.closest("table").insertAdjacentElement("afterend", panel);
        } else {
            getElement("evidence-table")?.parentElement?.appendChild(panel);
        }
    }

    panel.innerHTML = "";

    const heading = document.createElement("h2");
    heading.textContent = "Evidence Integrity Verification History";
    heading.style.color = "#38bdf8";
    panel.appendChild(heading);

    const evidenceHeading = document.createElement("h3");
    evidenceHeading.textContent =
        `${data.evidence_code || ""} - ${data.evidence_name || ""}`;
    panel.appendChild(evidenceHeading);

    const total = document.createElement("p");
    total.textContent =
        `Total Integrity Verifications: ${data.total_verifications ?? 0}`;
    total.style.fontWeight = "bold";
    panel.appendChild(total);

    if (!Array.isArray(data.integrity_history) || !data.integrity_history.length) {
        const empty = document.createElement("p");
        empty.textContent = "No integrity verification records are available.";
        panel.appendChild(empty);
    } else {
        const table = createHistoryTable(
            [
                "Verification ID",
                "Verification Status",
                "Details",
                "Performed At"
            ],
            data.integrity_history,
            record => [
                record.custody_id,
                record.action,
                record.details,
                record.performed_at
                    ? new Date(record.performed_at).toLocaleString()
                    : "-"
            ]
        );

        data.integrity_history.forEach((record, index) => {
            const statusCell = table.rows[index + 1]?.cells[1];

            if (statusCell) {
                statusCell.style.fontWeight = "bold";

                if (record.action === "Integrity Verified") {
                    statusCell.style.color = "#22c55e";
                } else if (record.action === "Integrity Check Failed") {
                    statusCell.style.color = "#ef4444";
                }
            }
        });

        panel.appendChild(table);
    }

    const closeButton = document.createElement("button");
    closeButton.textContent = "Close Integrity History";
    closeButton.type = "button";
    closeButton.style.marginTop = "18px";
    closeButton.addEventListener("click", () => panel.remove());

    panel.appendChild(closeButton);

    panel.scrollIntoView({ behavior: "smooth", block: "start" });
}


// =============================================
// DAY 19: DOWNLOAD CUSTODY REPORT
// =============================================

async function downloadCustodyReport(evidenceId, button) {
    if (button) {
        button.disabled = true;
        button.textContent = "Generating PDF...";
    }

    try {
        const response = await fetch(
            `${API_URL}/api/evidence/${evidenceId}/custody-report`
        );

        if (!response.ok) {
            const errorData = await response.json().catch(() => ({}));
            throw new Error(errorData.error || "Unable to generate custody report.");
        }

        const blob = await response.blob();
        const downloadUrl = window.URL.createObjectURL(blob);

        const link = document.createElement("a");
        link.href = downloadUrl;
        link.download =
            `CyberSleuth_Custody_Report_EVD-${String(evidenceId).padStart(5, "0")}.pdf`;

        document.body.appendChild(link);
        link.click();
        link.remove();

        setTimeout(() => window.URL.revokeObjectURL(downloadUrl), 1000);

    } catch (error) {
        alert("Custody report download failed:\n" + error.message);

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Download Custody Report";
        }
    }
}


// =============================================
// DAY 35: DOWNLOAD EVIDENCE AUDIT PDF REPORT
// =============================================

async function downloadEvidenceAuditReport(evidenceId, button) {
    if (button) {
        button.disabled = true;
        button.textContent = "Generating Report...";
    }

    try {
        const response = await fetch(
            `${API_URL}/api/evidence/${evidenceId}/audit-report`
        );

        if (!response.ok) {
            const errorData = await response.json().catch(() => ({}));
            throw new Error(errorData.error || "Unable to generate evidence audit report.");
        }

        const blob = await response.blob();
        const downloadUrl = window.URL.createObjectURL(blob);

        const link = document.createElement("a");
        link.href = downloadUrl;
        link.download =
            `CyberSleuth_Evidence_Audit_Report_EVD-${String(evidenceId).padStart(5, "0")}.pdf`;

        document.body.appendChild(link);
        link.click();
        link.remove();

        setTimeout(() => window.URL.revokeObjectURL(downloadUrl), 1000);

        showMessage(
            "evidence-audit-message",
            "Evidence audit PDF report downloaded successfully!"
        );

    } catch (error) {
        console.error("Evidence audit report download error:", error);
        alert("Evidence audit report download failed:\n" + error.message);

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Download Audit Report";
        }
    }
}


// =============================================
// DAY 28: INVESTIGATION ANALYTICS DASHBOARD
// =============================================

async function loadInvestigationAnalytics() {
    const button = getElement("refresh-investigation-analytics");

    if (button) {
        button.disabled = true;
        button.textContent = "Loading...";
    }

    try {
        const data = await fetchJSON(
            `${API_URL}/api/investigations/analytics`
        );

        const overview = data.overview || {};

        const analyticsFields = {
            "analytics-total": overview.total_investigations ?? 0,
            "analytics-pending": overview.pending_investigations ?? 0,
            "analytics-active": overview.active_investigations ?? 0,
            "analytics-resolved": overview.resolved_investigations ?? 0,
            "analytics-resolution-rate": `${overview.resolution_rate ?? 0}%`
        };

        Object.entries(analyticsFields).forEach(([id, value]) => {
            const element = getElement(id);
            if (element) element.textContent = value;
        });

        const severityContainer = getElement("analytics-severity");

        if (severityContainer) {
            severityContainer.innerHTML = "";

            const severityRecords = data.severity_statistics || [];

            if (!severityRecords.length) {
                severityContainer.textContent = "No severity records available.";
            } else {
                severityRecords.forEach(record => {
                    const item = document.createElement("p");
                    item.textContent = `${record.severity}: ${record.total}`;
                    severityContainer.appendChild(item);
                });
            }
        }

        const statusContainer = getElement("analytics-status");

        if (statusContainer) {
            statusContainer.innerHTML = "";

            const statusRecords = data.status_statistics || [];

            if (!statusRecords.length) {
                statusContainer.textContent = "No status records available.";
            } else {
                statusRecords.forEach(record => {
                    const item = document.createElement("p");
                    item.textContent = `${record.status}: ${record.total}`;
                    statusContainer.appendChild(item);
                });
            }
        }

        showMessage(
            "investigation-analytics-message",
            "Investigation analytics loaded successfully."
        );

    } catch (error) {
        console.error("Investigation analytics error:", error);

        showMessage(
            "investigation-analytics-message",
            "Unable to load investigation analytics: " + error.message,
            false
        );

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Refresh Analytics";
        }
    }
}


// =============================================
// DAY 34: EVIDENCE ACTIVITY AUDIT DASHBOARD
// =============================================

async function loadEvidenceAudit(evidenceId, button) {
    if (button) {
        button.disabled = true;
        button.textContent = "Loading Audit...";
    }

    try {
        const summaryData = await fetchJSON(
            `${API_URL}/api/evidence/${evidenceId}/audit-summary`
        );

        const auditData = await fetchJSON(
            `${API_URL}/api/evidence/${evidenceId}/audit`
        );

        displayEvidenceAudit(summaryData, auditData);

        showMessage(
            "evidence-audit-message",
            "Evidence activity audit loaded successfully."
        );

        getElement("evidence-audit-section")?.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });

    } catch (error) {
        console.error("Evidence audit error:", error);

        showMessage(
            "evidence-audit-message",
            "Unable to load evidence audit: " + error.message,
            false
        );

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "View Activity Audit";
        }
    }
}


function displayEvidenceAudit(summaryData, auditData) {
    const total = getElement("audit-total-activities");
    if (total) total.textContent = summaryData.total_activities ?? 0;

    const summaryRecords =
        Array.isArray(summaryData.activity_summary)
            ? summaryData.activity_summary
            : [];

    let metadataCount = 0;
    let verifiedCount = 0;

    summaryRecords.forEach(record => {
        if (record.action === "Metadata Analyzed") {
            metadataCount = Number(record.total) || 0;
        }

        if (record.action === "Integrity Verified") {
            verifiedCount = Number(record.total) || 0;
        }
    });

    const metadata = getElement("audit-metadata-count");
    const verified = getElement("audit-verified-count");

    if (metadata) metadata.textContent = metadataCount;
    if (verified) verified.textContent = verifiedCount;

    const evidenceName = getElement("audit-evidence-name");

    if (evidenceName) {
        evidenceName.textContent =
            `Evidence: ${auditData.evidence_code || ""} - ${auditData.evidence_name || ""}`;
    }

    const summaryContainer = getElement("audit-summary-container");

    if (summaryContainer) {
        summaryContainer.innerHTML = "";

        if (!summaryRecords.length) {
            summaryContainer.textContent = "No activity summary available.";
        } else {
            summaryContainer.appendChild(
                createHistoryTable(
                    ["Activity", "Total Occurrences"],
                    summaryRecords,
                    record => [record.action, record.total]
                )
            );
        }
    }

    const historyContainer = getElement("evidence-audit-history-container");

    if (historyContainer) {
        historyContainer.innerHTML = "";

        const activities =
            Array.isArray(auditData.activities)
                ? auditData.activities
                : [];

        if (!activities.length) {
            historyContainer.textContent =
                "No evidence activities have been recorded.";
        } else {
            historyContainer.appendChild(
                createHistoryTable(
                    [
                        "Activity ID",
                        "Evidence ID",
                        "Action",
                        "Details",
                        "Performed At"
                    ],
                    activities,
                    activity => [
                        activity.custody_id,
                        activity.evidence_id,
                        activity.action,
                        activity.details,
                        activity.performed_at
                            ? new Date(activity.performed_at).toLocaleString()
                            : "-"
                    ]
                )
            );
        }
    }
}




// =============================================
// DAY 29: EVIDENCE INTEGRITY VERIFICATION ANALYTICS
// =============================================

async function loadIntegrityAnalytics() {
    const button = getElement("refresh-integrity-analytics");

    if (button) {
        button.disabled = true;
        button.textContent = "Loading...";
    }

    try {
        const data = await fetchJSON(
            `${API_URL}/api/evidence/integrity-analytics`
        );

        const fields = {
            "integrity-analytics-total": data.total_verifications ?? 0,
            "integrity-analytics-successful": data.successful_verifications ?? 0,
            "integrity-analytics-failed": data.failed_verifications ?? 0,
            "integrity-analytics-rate": `${data.success_rate ?? 0}%`,
            "integrity-analytics-current-verified": data.currently_verified ?? 0,
            "integrity-analytics-current-failed": data.currently_failed ?? 0,
            "integrity-analytics-pending": data.pending_verification ?? 0
        };

        Object.entries(fields).forEach(([id, value]) => {
            const element = getElement(id);
            if (element) element.textContent = value;
        });

        renderDailyIntegrityStatistics(data.daily_statistics || []);
        renderIntegrityVerificationHistory(data.verification_history || []);

        showMessage(
            "integrity-analytics-message",
            data.message || "Evidence integrity analytics loaded successfully."
        );

    } catch (error) {
        console.error("Integrity analytics error:", error);
        showMessage(
            "integrity-analytics-message",
            "Unable to load integrity analytics: " + error.message,
            false
        );

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Refresh Integrity Analytics";
        }
    }
}


function renderDailyIntegrityStatistics(records) {
    const container = getElement("integrity-daily-statistics");
    if (!container) return;

    container.innerHTML = "";

    if (!Array.isArray(records) || records.length === 0) {
        container.textContent = "No daily verification records available yet.";
        return;
    }

    const table = createHistoryTable(
        [
            "Date",
            "Total Verifications",
            "Successful",
            "Failed"
        ],
        records,
        record => [
            record.verification_date,
            record.total_verifications,
            record.successful_verifications,
            record.failed_verifications
        ]
    );

    container.appendChild(table);

    // Simple CSS-based bar visualization; no chart library required.
    const chartTitle = document.createElement("h4");
    chartTitle.textContent = "Daily Verification Activity";
    chartTitle.style.marginTop = "22px";
    container.appendChild(chartTitle);

    const chart = document.createElement("div");
    chart.style.display = "grid";
    chart.style.gap = "12px";
    chart.style.marginTop = "12px";

    const maxValue = Math.max(
        1,
        ...records.map(record => Number(record.total_verifications) || 0)
    );

    records.forEach(record => {
        const row = document.createElement("div");
        row.style.display = "grid";
        row.style.gridTemplateColumns = "110px minmax(80px, 1fr) 45px";
        row.style.alignItems = "center";
        row.style.gap = "10px";

        const date = document.createElement("span");
        date.textContent = record.verification_date || "-";

        const track = document.createElement("div");
        track.style.height = "14px";
        track.style.background = "#1e293b";
        track.style.borderRadius = "8px";
        track.style.overflow = "hidden";

        const bar = document.createElement("div");
        const value = Number(record.total_verifications) || 0;
        bar.style.height = "100%";
        bar.style.width = `${(value / maxValue) * 100}%`;
        bar.style.background = "#38bdf8";
        bar.style.borderRadius = "8px";
        track.appendChild(bar);

        const count = document.createElement("strong");
        count.textContent = String(value);

        row.append(date, track, count);
        chart.appendChild(row);
    });

    container.appendChild(chart);
}


function renderIntegrityVerificationHistory(records) {
    const container = getElement("integrity-verification-history");
    if (!container) return;

    container.innerHTML = "";

    if (!Array.isArray(records) || records.length === 0) {
        container.textContent = "No integrity verification history available yet.";
        return;
    }

    container.appendChild(
        createHistoryTable(
            [
                "Verification ID",
                "Evidence Code",
                "Evidence Name",
                "Result",
                "Details",
                "Performed At"
            ],
            records,
            record => [
                record.verification_id,
                record.evidence_code,
                record.evidence_name,
                record.action,
                record.details,
                record.performed_at
                    ? new Date(record.performed_at).toLocaleString()
                    : "-"
            ]
        )
    );
}


// =============================================
// SAFE EVENT LISTENER HELPER
// =============================================

function addListener(id, eventName, callback) {
    const element = getElement(id);

    if (element) {
        element.addEventListener(eventName, callback);
    } else {
        console.warn(`HTML element not found: ${id}`);
    }
}


// =============================================
// PAGE INITIALIZATION
// =============================================

document.addEventListener("DOMContentLoaded", () => {

    loadDashboard();
    loadAnomalies();
    loadInvestigations();
    loadEvidence();
    loadIntegrityStatistics();
    loadIntegrityAnalytics();
    loadInvestigationAnalytics();

    // INVESTIGATION SEARCH
    addListener("search-investigations-button", "click", searchInvestigations);
    addListener("clear-investigation-search", "click", clearInvestigationSearch);

    addListener("investigation-search", "keydown", event => {
        if (event.key === "Enter") {
            event.preventDefault();
            searchInvestigations();
        }
    });

    addListener("investigation-severity-filter", "change", searchInvestigations);
    addListener("investigation-status-filter", "change", searchInvestigations);
    addListener("investigation-sort", "change", searchInvestigations);
    addListener("reset-investigation-filters", "click", clearInvestigationSearch);

    // EVIDENCE SEARCH
    addListener("search-evidence-button", "click", searchEvidence);

    addListener("evidence-search-input", "keydown", event => {
        if (event.key === "Enter") {
            event.preventDefault();
            searchEvidence();
        }
    });

    addListener("evidence-type-filter", "change", applyEvidenceFilters);
    addListener("evidence-integrity-filter", "change", applyEvidenceFilters);
    addListener("evidence-sort", "change", applyEvidenceFilters);
    addListener("reset-evidence-controls-button", "click", resetEvidenceControls);
    addListener("clear-evidence-search-button", "click", clearEvidenceSearch);

});