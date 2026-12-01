const canvas = document.querySelector('.topology-canvas');
const selectedNode = document.querySelector('.map-viewport .map-node[aria-current]');

if (selectedNode) {
  const viewport = selectedNode.closest('.map-viewport');
  const bounds = viewport.getBoundingClientRect();
  const nodeBounds = selectedNode.getBoundingClientRect();
  if (nodeBounds.bottom > bounds.bottom || nodeBounds.top < bounds.top) {
    viewport.scrollTop += nodeBounds.top - bounds.top - (bounds.height - nodeBounds.height) / 2;
  }
}

if (canvas) {
  const svg = canvas.querySelector('.topology-lines');
  const edges = JSON.parse(canvas.dataset.edges);
  const vipLinks = JSON.parse(canvas.dataset.vipLinks);
  const selectedHost = canvas.dataset.selectedHost;
  const selectedSubnet = Number(canvas.dataset.selectedSubnet);

  function connector(x1, y1, lane, x2, y2, rounded) {
    if (y1 === y2) return `M ${x1} ${y1} H ${x2}`;
    const straight = `M ${x1} ${y1} H ${lane} V ${y2} H ${x2}`;
    if (!rounded) return straight;

    const radius = Math.min(6, (lane - x1) / 2, (x2 - lane) / 2, Math.abs(y2 - y1) / 2);
    if (radius <= 0) return straight;
    const direction = Math.sign(y2 - y1);
    return `M ${x1} ${y1} H ${lane - radius}
      Q ${lane} ${y1} ${lane} ${y1 + direction * radius}
      V ${y2 - direction * radius} Q ${lane} ${y2} ${lane + radius} ${y2} H ${x2}`;
  }

  function drawVipLinks(boxes, origin, paths) {
    const bundles = new Map();
    for (const [vipId, hostId, role] of vipLinks) {
      const vip = boxes.get(`map-host-${vipId}`);
      const host = boxes.get(`map-host-${hostId}`);
      if (!vip || !host) continue;
      const key = `${vipId}:${role}`;
      if (!bundles.has(key)) bundles.set(key, { vip, role, hosts: [] });
      bundles.get(key).hosts.push(host);
    }

    // Keep role links on the right of the nodes, away from the IP attachment lines.
    for (const [index, { vip, role, hosts }] of [...bundles.values()].entries()) {
      const start = vip.right - origin.left;
      const rail = start + (origin.width - start) * (0.22 + 0.56 * (index + 1) / (bundles.size + 1));
      const offset = role === 'failover' ? -4 : 4;
      const y = vip.top + vip.height / 2 - origin.top + offset;
      let low = y;
      let high = y;
      const branches = hosts.map(host => {
        const target = host.top + host.height / 2 - origin.top + offset;
        low = Math.min(low, target);
        high = Math.max(high, target);
        return `M ${rail} ${target} H ${host.right - origin.left}`;
      });
      const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      path.setAttribute('d', [`M ${start} ${y} H ${rail}`, `M ${rail} ${low} V ${high}`, ...branches].join(' '));
      path.classList.add('vip-relationship', role);
      paths.append(path);
    }
  }

  function drawConnections() {
    const origin = canvas.getBoundingClientRect();
    const boxes = new Map(Array.from(canvas.querySelectorAll('.map-node'),
      node => [node.id, node.getBoundingClientRect()]));
    const bundles = new Map();
    const hostCounts = new Map();
    for (const [subnetId, hostId] of edges) {
      const subnet = boxes.get(`map-subnet-${subnetId}`);
      const host = boxes.get(`map-host-${hostId}`);
      if (!subnet || !host) continue;
      if (!bundles.has(subnetId)) bundles.set(subnetId, { subnetId, subnet, hosts: [] });
      bundles.get(subnetId).hosts.push({ hostId, host });
      hostCounts.set(hostId, (hostCounts.get(hostId) ?? 0) + 1);
    }

    const routes = [...bundles.values()].sort((a, b) => a.subnet.top - b.subnet.top);
    const hostPorts = new Map();
    const background = [];
    const highlighted = [];
    for (const [index, { subnetId, subnet, hosts }] of routes.entries()) {
      const x1 = subnet.right - origin.left;
      const y1 = subnet.top + subnet.height / 2 - origin.top;
      const x2 = hosts[0].host.left - origin.left;
      const lane = x1 + (x2 - x1) * (0.18 + 0.64 * (index + 1) / (routes.length + 1));
      const branches = hosts.map(({ hostId, host }) => {
        const slot = hostPorts.get(hostId) ?? 0;
        hostPorts.set(hostId, slot + 1);
        const count = hostCounts.get(hostId);
        const spacing = Math.min(5, Math.max(0, host.height - 10) / Math.max(1, count - 1));
        const y = host.top + host.height / 2 - origin.top + (slot - (count - 1) / 2) * spacing;
        return { hostId, y };
      });

      // One spine per subnet, with short taps to its hosts and separate ports for multi-homed hosts.
      let lo = y1;
      let hi = y1;
      for (const { y } of branches) {
        lo = Math.min(lo, y);
        hi = Math.max(hi, y);
      }
      const single = branches.length === 1;
      const path = single ? connector(x1, y1, lane, x2, branches[0].y, true)
        : [`M ${x1} ${y1} H ${lane}`, `M ${lane} ${lo} V ${hi}`,
          ...branches.map(({ y }) => `M ${lane} ${y} H ${x2}`)].join(' ');
      if (subnetId === selectedSubnet) {
        highlighted.push(path);
      } else {
        const selectedBranch = branches.find(({ hostId }) => String(hostId) === selectedHost);
        if (!single || !selectedBranch) background.push(path);
        if (selectedBranch) highlighted.push(connector(x1, y1, lane, x2, selectedBranch.y, single));
      }
    }

    const paths = document.createDocumentFragment();
    function appendPath(geometry, active) {
      const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      path.setAttribute('d', geometry);
      if (active) path.classList.add('selected');
      paths.append(path);
    }
    svg.classList.toggle('has-highlight', highlighted.length > 0);
    for (const geometry of background) appendPath(geometry, false);
    for (const geometry of highlighted) appendPath(geometry, true);
    drawVipLinks(boxes, origin, paths);
    svg.replaceChildren(paths);
  }

  drawConnections();
  new ResizeObserver(drawConnections).observe(canvas);
}
