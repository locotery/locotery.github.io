const RESOURCES = [
  { name: "orders-api", stack: "prod", service: "ECS", region: "eu-central-1", tags: { Owner: "payments", CostCentre: "fin-204" } },
  { name: "orders-db", stack: "prod", service: "RDS", region: "eu-central-1", tags: { Owner: "payments" } },
  { name: "reports-bucket", stack: "prod", service: "S3", region: "global", tags: { Owner: "", CostCentre: "fin-204" } },
  { name: "edge-cdn", stack: "prod", service: "CloudFront", region: "global", tags: { Owner: "web", CostCentre: "web-010" } },
  { name: "session-cache", stack: "stg", service: "ElastiCache", region: "eu-central-1", tags: { Owner: "identity", CostCentre: "id-077" } },
  { name: "staging-app", stack: "stg", service: "ECS", region: "eu-west-1", tags: { Owner: "" } },
  { name: "bastion-01", stack: "dev", service: "EC2", region: "eu-central-1", tags: { Owner: "platform" } },
  { name: "dev-postgres", stack: "dev", service: "RDS", region: "eu-central-1", tags: { Owner: "", CostCentre: "eng-003" } },
  { name: "build-runner", stack: "controlplane", service: "EC2", region: "eu-central-1", tags: { Owner: "platform", CostCentre: "ops-001" } },
  { name: "central-logs", stack: "controlplane", service: "S3", region: "global", tags: { Owner: "platform", CostCentre: "ops-001" } },
  { name: "vpn-gateway", stack: "controlplane", service: "EC2", region: "eu-west-1", tags: { Owner: "" } },
  { name: "alb-public", stack: "prod", service: "ALB", region: "eu-central-1", tags: { Owner: "web", CostCentre: "web-010" } },
];

const REQUIRED_TAGS = ["Owner", "CostCentre"];

const FINDINGS = [
  { id: "EXAMPLE-001", title: "Sample PostgreSQL engine CVE", resource: "orders-db", stack: "prod", cvss: 9.8, exploited: true, basis: "exact" },
  { id: "EXAMPLE-002", title: "Sample Redis parser CVE", resource: "session-cache", stack: "stg", cvss: 7.5, exploited: false, basis: "range" },
  { id: "EXAMPLE-003", title: "Sample nginx image CVE", resource: "orders-api", stack: "prod", cvss: 8.1, exploited: true, basis: "image-tag" },
  { id: "EXAMPLE-004", title: "Sample MySQL range CVE", resource: "dev-postgres", stack: "dev", cvss: 5.3, exploited: false, basis: "all-versions" },
  { id: "EXAMPLE-005", title: "Sample RDS unencrypted storage", resource: "dev-postgres", stack: "dev", cvss: 6.5, exploited: false, basis: "posture rule" },
  { id: "EXAMPLE-006", title: "Sample open SSH to the internet", resource: "bastion-01", stack: "dev", cvss: 9.1, exploited: false, basis: "posture rule" },
];

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

function severityFromCvss(score) {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}

function missingTags(resource) {
  return REQUIRED_TAGS.filter((key) => !resource.tags[key]);
}

function cell(text, className) {
  const td = document.createElement("td");
  td.textContent = text;
  if (className) td.className = className;
  return td;
}

function renderInventory(form) {
  const data = new FormData(form);
  const stack = data.get("stack");
  const service = data.get("service");
  const query = String(data.get("q") || "").trim().toLowerCase();
  const onlyMissing = data.get("missingTags") === "on";

  const matches = RESOURCES.filter((resource) => {
    if (stack !== "all" && resource.stack !== stack) return false;
    if (service !== "all" && resource.service !== service) return false;
    if (onlyMissing && missingTags(resource).length === 0) return false;
    if (query) {
      const haystack = [resource.name, ...Object.values(resource.tags)].join(" ").toLowerCase();
      if (!haystack.includes(query)) return false;
    }
    return true;
  });

  const rows = document.getElementById("inventory-rows");
  rows.replaceChildren(
    ...matches.map((resource) => {
      const tr = document.createElement("tr");
      tr.append(cell(resource.name), cell(resource.stack), cell(resource.service), cell(resource.region));

      const tagsCell = document.createElement("td");
      const absent = missingTags(resource);
      if (absent.length) {
        const span = document.createElement("span");
        span.className = "tag-missing";
        span.textContent = `Missing ${absent.join(", ")}`;
        tagsCell.append(span);
      } else {
        const span = document.createElement("span");
        span.className = "tag-ok";
        span.textContent = "Compliant";
        tagsCell.append(span);
      }
      tr.append(tagsCell);
      return tr;
    }),
  );

  document.getElementById("inventory-empty").hidden = matches.length > 0;
  renderInventoryStats(matches);
}

function renderInventoryStats(matches) {
  const stats = document.getElementById("inventory-stats");
  const noncompliant = matches.filter((resource) => missingTags(resource).length > 0).length;
  stats.replaceChildren(
    pill(`${matches.length} resources`),
    pill(`${noncompliant} missing required tags`),
  );
}

function pill(text) {
  const span = document.createElement("span");
  span.className = "pill";
  span.textContent = text;
  return span;
}

function populateServices() {
  const select = document.querySelector('#inventory-filters select[name="service"]');
  const services = [...new Set(RESOURCES.map((resource) => resource.service))].sort();
  for (const service of services) {
    const option = document.createElement("option");
    option.value = service;
    option.textContent = service;
    select.append(option);
  }
}

function renderFindings() {
  const severity = document.getElementById("severity-filter").value;
  const exploitedOnly = document.getElementById("exploited-only").checked;

  const ranked = FINDINGS
    .map((finding) => ({ ...finding, severity: severityFromCvss(finding.cvss) }))
    .filter((finding) => severity === "all" || finding.severity === severity)
    .filter((finding) => !exploitedOnly || finding.exploited)
    .sort((a, b) => Number(b.exploited) - Number(a.exploited) || b.cvss - a.cvss);

  const rows = document.getElementById("finding-rows");
  rows.replaceChildren(
    ...ranked.map((finding) => {
      const tr = document.createElement("tr");

      const titleCell = document.createElement("td");
      const title = document.createElement("strong");
      title.textContent = finding.id;
      const detail = document.createElement("small");
      detail.textContent = finding.title;
      titleCell.append(title, document.createElement("br"), detail);

      const severityCell = document.createElement("td");
      const severityLabel = document.createElement("span");
      severityLabel.className = `sev sev-${finding.severity}`;
      severityLabel.textContent = finding.severity;
      severityCell.append(severityLabel);

      const exploitedCell = document.createElement("td");
      if (finding.exploited) {
        exploitedCell.className = "yes";
        exploitedCell.textContent = "Yes (KEV)";
      } else {
        exploitedCell.textContent = "No";
      }

      tr.append(
        titleCell,
        cell(`${finding.resource} (${finding.stack})`),
        severityCell,
        cell(finding.cvss.toFixed(1)),
        exploitedCell,
        cell(finding.basis),
      );
      return tr;
    }),
  );

  document.getElementById("finding-empty").hidden = ranked.length > 0;
}

function applyTheme(choice) {
  const root = document.documentElement;
  if (choice === "auto") {
    root.removeAttribute("data-theme");
  } else {
    root.setAttribute("data-theme", choice);
  }
  document.querySelector("[data-theme-label]").textContent =
    choice === "auto" ? "Auto" : choice === "dark" ? "Dark" : "Light";
  localStorage.setItem("locotery-theme", choice);
}

function setupTheme() {
  const saved = localStorage.getItem("locotery-theme") || "auto";
  applyTheme(saved);
  document.querySelector("[data-theme-toggle]").addEventListener("click", () => {
    const order = ["auto", "light", "dark"];
    const current = localStorage.getItem("locotery-theme") || "auto";
    applyTheme(order[(order.indexOf(current) + 1) % order.length]);
  });
}

function setupCopyButtons() {
  for (const button of document.querySelectorAll("[data-copy]")) {
    button.addEventListener("click", async () => {
      const code = button.parentElement.querySelector("code").textContent;
      try {
        await navigator.clipboard.writeText(code);
        button.textContent = "Copied";
      } catch {
        button.textContent = "Copy failed";
      }
      setTimeout(() => (button.textContent = "Copy"), 1500);
    });
  }
}

function init() {
  populateServices();

  const form = document.getElementById("inventory-filters");
  form.addEventListener("input", () => renderInventory(form));
  form.addEventListener("change", () => renderInventory(form));
  renderInventory(form);

  document.getElementById("severity-filter").addEventListener("change", renderFindings);
  document.getElementById("exploited-only").addEventListener("change", renderFindings);
  renderFindings();

  setupTheme();
  setupCopyButtons();
}

init();
