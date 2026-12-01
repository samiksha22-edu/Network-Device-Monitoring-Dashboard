setInterval(async () => {
  let r = await fetch("/api/data");
  let d = await r.json();
  let tbody = document.getElementById("tbody");
  tbody.innerHTML = "";
  let count = Object.keys(d.devices).length;
  document.getElementById("c1").innerText = count;
  document.getElementById("c2").innerText = d.alerts.length;
  for (let ip in d.devices) {
    let dev = d.devices[ip];
    tbody.innerHTML += `<tr><td>${ip}</td><td>${dev.mac}</td><td>${dev.company}</td><td>${dev.count}</td><td>${dev.status}</td></tr>`;
  }
  let a = document.getElementById("alerts");
  a.innerHTML = d.alerts.map(x => `<p>⚠️ ${x}</p>`).join("");
}, 2000);