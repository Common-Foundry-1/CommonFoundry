// Live GPU catalog for /rent/: reads the public catalog JSON that Common Foundry's directory server publishes and
// draws one card per listed machine. No wallet, no keys, nothing private: the file holds only what hosts sign.
(function () {
  "use strict";
  var CATALOG_URL = "https://sg-rpc.commonfoundry.ai/stats/marketplace.json";
  var REFRESH_MS = 60000;

  // Uptime, when the catalog carries it: a number is the measured share (already rounded down to 0.1), null means the
  // machine is new on the marketplace, a missing key means unknown (an older catalog file): then nothing is shown.
  function uptimeKind(host) {
    if (typeof host.uptime_percent === "number") return "measured";
    return host.uptime_percent === null ? "new" : null;
  }
  function uptimePill(host) {
    var kind = uptimeKind(host);
    if (kind === "new") return { text: "New on the marketplace", title: null };
    if (kind !== "measured") return null;
    var v = host.uptime_percent;
    var shown = v === 100 ? "100" : (Math.floor(v * 10 + 1e-9) / 10).toFixed(1);
    var days = Number(host.uptime_days_observed);
    var n = days >= 0 && days < 30 ? Math.max(3, Math.floor(days)) : 30;
    return { text: "Uptime " + shown + "%", title: "Measured over the last " + n + " days" };
  }
  // "Highest uptime": measured machines by uptime, then new ones, then ones without a figure; the catalog's own price
  // order breaks ties. "Lowest price" keeps the catalog's order.
  function sortHosts(hosts, mode) {
    if (mode !== "uptime") return hosts.slice();
    function group(host) { var k = uptimeKind(host); return k === "measured" ? 0 : k === "new" ? 1 : 2; }
    return hosts.map(function (host, i) { return { host: host, i: i }; }).sort(function (a, b) {
      var ga = group(a.host), gb = group(b.host);
      if (ga !== gb) return ga - gb;
      if (ga === 0 && a.host.uptime_percent !== b.host.uptime_percent) return b.host.uptime_percent - a.host.uptime_percent;
      return a.i - b.i;
    }).map(function (x) { return x.host; });
  }
  if (typeof module === "object" && module.exports) {
    module.exports = { uptimeKind: uptimeKind, uptimePill: uptimePill, sortHosts: sortHosts };
    return;
  }

  var cards = document.getElementById("cards");
  var empty = document.getElementById("empty");
  var status = document.getElementById("status");
  var payFilter = document.getElementById("pay-filter");
  var sortControl = document.getElementById("sort-control");
  var uptimeNote = document.getElementById("uptime-note");
  var pay = "any";
  var sort = "price";
  var last = null;

  function text(tag, className, value) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (value !== undefined && value !== null) node.textContent = String(value);
    return node;
  }
  function spec(dl, label, value) {
    var wrap = document.createElement("div");
    wrap.appendChild(text("dt", null, label));
    wrap.appendChild(text("dd", null, value));
    dl.appendChild(wrap);
  }
  // Memory as GPU clouds list it: the nearest whole GB (a 16 GB card reports 15.92 GiB usable).
  function gib(mib) { var v = mib / 1024; return (v >= 4 ? String(Math.round(v)) : v.toFixed(1)) + " GB"; }
  // System RAM as GPU clouds list it: the MiB the machine reports, over 1,000, to the nearest whole GB.
  function ramGb(mib) { return Math.round(mib / 1000) + " GB"; }
  function hours(seconds) {
    var h = Math.round(Number(seconds) / 3600);
    return h >= 24 && h % 24 === 0 ? (h / 24) + (h === 24 ? " day" : " days") : h + " h";
  }
  function price(host) {
    var cmfd = Number(host.price_cmfd_per_hour);
    return (cmfd >= 10 ? cmfd.toFixed(1) : cmfd.toFixed(2)) + " CMFD";
  }
  // What a machine accepts, when the catalog says so (an older catalog file has no "payments": then only the CMFD
  // price is shown, as before). USDT is on BNB Chain and priced per GPU per hour; the card shows the whole machine.
  function takesCmfd(host) { return !host.payments || host.payments.cmfd !== false; }
  function usdtPerHour(host) {
    var terms = host.payments && host.payments.usdt && host.payments.usdt["bnb-chain"];
    var micro = terms ? Number(terms.micro_usdt_per_gpu_hour) : 0;
    return micro > 0 ? micro * ((host.gpus && host.gpus.length) || 1) / 1e6 : null;
  }
  function takesUsdt(host) { return !!(host.payments && host.payments.usdt && host.payments.usdt["bnb-chain"]); }
  function usdtPrice(value) { return (value >= 10 ? value.toFixed(1) : value.toFixed(2)) + " USDT"; }
  function accepted(host) { return pay === "any" || (pay === "cmfd" ? takesCmfd(host) : takesUsdt(host)); }
  var VERIFICATION = {
    passed: ["ok", "Tested"],
    not_tested: ["idle", "Not tested yet"],
    failed: ["no", "Failed its last test"],
    different_hardware: ["no", "Hardware changed since test"]
  };

  function card(host) {
    var li = text("li", "card");
    var gpu = host.gpus && host.gpus[0];
    var top = text("div", "card-top");
    var title = text("h3", "gpu", gpu ? gpu.model.replace(/^NVIDIA /, "") : "GPU");
    var sub = [];
    if (gpu) sub.push(gib(gpu.vram_mib) + " VRAM");
    if (host.gpus && host.gpus.length > 1) sub.push(host.gpus.length + " GPUs");
    if (gpu && gpu.pcie) sub.push("PCIe " + gpu.pcie.generation + ".0 x" + gpu.pcie.width);
    title.appendChild(text("small", null, sub.join(" · ")));
    top.appendChild(title);
    var p = text("div", "price");
    var usdt = usdtPerHour(host);
    if (takesCmfd(host)) {
      p.appendChild(text("b", null, price(host)));
      p.appendChild(text("small", null, "per hour"));
      if (host.price_usd_per_hour !== undefined) p.appendChild(text("span", "usd", "≈ $" + Number(host.price_usd_per_hour).toFixed(2)));
    }
    if (takesUsdt(host)) {
      p.appendChild(text("b", takesCmfd(host) ? "or" : null, usdt === null ? "USDT" : usdtPrice(usdt)));
      p.appendChild(text("small", null, usdt === null ? "price shown in the Hub" : "per hour"));
    }
    top.appendChild(p);
    li.appendChild(top);

    var dl = text("dl", "specs");
    var cpu = host.cpu_cores + " cores" + (host.cpu_threads ? " / " + host.cpu_threads + " threads" : "");
    if (host.cpu_model) spec(dl, "CPU", host.cpu_model.replace(/ with Radeon Graphics$/, "") + " · " + cpu);
    else spec(dl, "CPU", cpu);
    spec(dl, "RAM", ramGb(host.ram_mib));
    spec(dl, "Disk", host.disk_gib + " GiB");
    spec(dl, "Network", host.download_mbps + " ↓ / " + host.upload_mbps + " ↑ Mbit/s");
    spec(dl, "Driver", host.driver_version + " · CUDA " + host.cuda_version);
    spec(dl, "Max rental", hours(host.max_rental_seconds));
    li.appendChild(dl);

    var foot = text("div", "card-foot");
    var v = VERIFICATION[host.verification] || ["idle", host.verification];
    foot.appendChild(text("span", "pill " + v[0], v[1]));
    if (host.payments) foot.appendChild(text("span", "pill pay", takesCmfd(host) && takesUsdt(host) ? "CMFD or USDT" : takesUsdt(host) ? "USDT only" : takesCmfd(host) ? "CMFD only" : "Not taking rentals"));
    var up = uptimePill(host);
    if (up) {
      var upNode = text("span", "pill idle", up.text);
      if (up.title) upNode.title = up.title;
      foot.appendChild(upNode);
    }
    foot.appendChild(text("span", null, (host.region || "") + (host.traffic_price_per_gb_atoms === "0" ? " · no traffic charge" : "")));
    li.appendChild(foot);
    return li;
  }

  function render(data) {
    last = data;
    var all = (data && data.hosts) || [];
    // The "Pay with" choice appears once the catalog says what machines accept.
    if (payFilter) payFilter.hidden = !all.some(function (host) { return !!host.payments; });
    // The sort choice and the uptime line appear once the catalog carries uptime.
    var hasUptime = all.some(function (host) { return uptimeKind(host) !== null; });
    if (sortControl) sortControl.hidden = !hasUptime;
    if (uptimeNote) uptimeNote.hidden = !hasUptime;
    var hosts = sortHosts(all.filter(accepted), hasUptime ? sort : "price");
    cards.textContent = "";
    hosts.forEach(function (host) { cards.appendChild(card(host)); });
    empty.hidden = hosts.length > 0;
    empty.textContent = all.length && !hosts.length ? "No listed machine takes " + (pay === "cmfd" ? "CMFD" : "USDT") + " right now." :
      "No GPUs are listed right now. The list updates by itself; check back soon.";
    var when = new Date(data.observed_unix * 1000);
    var age = Math.round((Date.now() - when.getTime()) / 60000);
    status.textContent = hosts.length + (hosts.length === 1 ? " machine" : " machines") + " · height " + data.checked_height +
      " · " + (age <= 1 ? "updated just now" : "updated " + age + " min ago");
    status.classList.toggle("stale", age > 10);
  }

  function load() {
    fetch(CATALOG_URL, { cache: "no-store" })
      .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
      .then(render)
      .catch(function () {
        status.textContent = "The live list is not reachable right now; the renter app shows the same machines.";
        status.classList.add("stale");
        if (!cards.children.length) empty.hidden = false;
      });
  }
  if (payFilter) payFilter.addEventListener("click", function (event) {
    var choice = event.target && event.target.getAttribute && event.target.getAttribute("data-pay");
    if (!choice) return;
    pay = choice;
    Array.prototype.forEach.call(payFilter.querySelectorAll("[data-pay]"), function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-pay") === pay)); });
    if (last) render(last);
  });
  if (sortControl) sortControl.addEventListener("click", function (event) {
    var choice = event.target && event.target.getAttribute && event.target.getAttribute("data-sort");
    if (!choice) return;
    sort = choice;
    Array.prototype.forEach.call(sortControl.querySelectorAll("[data-sort]"), function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-sort") === sort)); });
    if (last) render(last);
  });
  load();
  setInterval(load, REFRESH_MS);
})();
