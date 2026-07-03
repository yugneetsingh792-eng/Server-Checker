const express = require('express');
const path = require('path');

let Cap;
let decoders;
let PROTOCOL;
let liveCaptureAvailable = false;

try {
  ({ Cap, decoders } = require('cap'));
  PROTOCOL = decoders.PROTOCOL;
  liveCaptureAvailable = true;
} catch (error) {
  console.warn('Live capture module unavailable:', error.message);
}

const app = express();
const PORT = process.env.PORT || 3001;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

function analyzeTraffic(rawTraffic) {
  const lines = rawTraffic
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  const protocols = new Map();
  const ports = new Map();
  const sources = new Set();
  const destinations = new Set();
  const suspiciousFlags = [];

  lines.forEach((line) => {
    const parts = line.split(/\s+/);
    const protocol = parts[0] || 'UNKNOWN';
    const source = parts[1] || 'unknown';
    const destination = parts[2] || 'unknown';
    const port = parts[3] || '0';

    protocols.set(protocol, (protocols.get(protocol) || 0) + 1);
    ports.set(port, (ports.get(port) || 0) + 1);
    sources.add(source);
    destinations.add(destination);

    if (protocol === 'TCP' && Number(port) > 1024) {
      suspiciousFlags.push(`Suspicious outbound connection on TCP:${port}`);
    }
  });

  if (lines.length > 20) {
    suspiciousFlags.push('High packet volume detected');
  }

  if (protocols.get('UDP')) {
    suspiciousFlags.push('UDP traffic detected');
  }

  return {
    totalPackets: lines.length,
    protocols: Object.fromEntries([...protocols.entries()].sort((a, b) => b[1] - a[1])),
    topPorts: [...ports.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5),
    uniqueSources: sources.size,
    uniqueDestinations: destinations.size,
    suspiciousFlags: suspiciousFlags.length ? suspiciousFlags : ['No immediate anomalies detected'],
    sample: lines.slice(0, 5)
  };
}

function summarizePackets(packets) {
  const protocols = new Map();
  const ports = new Map();
  const sources = new Set();
  const destinations = new Set();

  packets.forEach((packet) => {
    if (!packet) return;
    const protocol = packet.protocol || 'UNKNOWN';
    const port = String(packet.port || '0');
    protocols.set(protocol, (protocols.get(protocol) || 0) + 1);
    ports.set(port, (ports.get(port) || 0) + 1);
    if (packet.source) sources.add(packet.source);
    if (packet.destination) destinations.add(packet.destination);
  });

  return {
    totalPackets: packets.length,
    protocols: Object.fromEntries([...protocols.entries()].sort((a, b) => b[1] - a[1])),
    topPorts: [...ports.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5),
    uniqueSources: sources.size,
    uniqueDestinations: destinations.size,
    suspiciousFlags: packets.length > 100 ? ['High live capture throughput detected'] : ['Live capture active'],
    sample: packets.slice(0, 10)
  };
}

const captureState = {
  running: false,
  device: null,
  filter: null,
  packets: [],
  linkType: null,
  cap: null
};

function stopCapture() {
  if (captureState.cap) {
    try {
      captureState.cap.close();
    } catch (err) {
      // ignore cleanup errors
    }
  }

  captureState.running = false;
  captureState.device = null;
  captureState.filter = null;
  captureState.linkType = null;
  captureState.cap = null;
}

function parsePacket(buffer) {
  if (!decoders || !PROTOCOL) {
    return null;
  }

  try {
    let ret = decoders.Ethernet(buffer);
    if (ret.info.type !== PROTOCOL.ETHERNET.IPV4) {
      return null;
    }

    ret = decoders.IPV4(buffer, ret.offset);
    const source = ret.info.srcaddr;
    const destination = ret.info.dstaddr;

    if (ret.info.protocol === PROTOCOL.IP.TCP) {
      ret = decoders.TCP(buffer, ret.offset);
      return {
        protocol: 'TCP',
        source,
        destination,
        port: ret.info.srcport || ret.info.dstport
      };
    }

    if (ret.info.protocol === PROTOCOL.IP.UDP) {
      ret = decoders.UDP(buffer, ret.offset);
      return {
        protocol: 'UDP',
        source,
        destination,
        port: ret.info.srcport || ret.info.dstport
      };
    }

    return {
      protocol: `IP(${ret.info.protocol})`,
      source,
      destination,
      port: 0
    };
  } catch (error) {
    return null;
  }
}

function getDeviceList() {
  if (!Cap || !Cap.deviceList) {
    throw new Error('Live capture is unavailable. Install the cap module and Npcap/WinPcap.');
  }

  return Cap.deviceList().map((device) => ({
    name: device.name,
    description: device.description || device.name,
    addresses: (device.addresses || []).map((address) => ({
      addr: address.addr,
      netmask: address.netmask,
      family: address.family
    }))
  }));
}

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', message: 'Backend is running', liveCaptureAvailable });
});

app.post('/api/analyze', (req, res) => {
  const traffic = req.body?.traffic || '';

  if (!traffic.trim()) {
    return res.status(400).json({ error: 'Please paste a traffic sample to analyze.' });
  }

  const analysis = analyzeTraffic(traffic);
  res.json(analysis);
});

app.get('/api/capture/devices', (_req, res) => {
  try {
    res.json({ devices: getDeviceList() });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/capture/start', (req, res) => {
  if (!Cap) {
    return res.status(500).json({ error: 'Live capture support is not available on this server.' });
  }

  if (captureState.running) {
    return res.status(400).json({ error: 'Capture already running.' });
  }

  const { device, filter = '' } = req.body;

  if (!device) {
    return res.status(400).json({ error: 'Device is required to start capture.' });
  }

  try {
    const buffer = Buffer.alloc(65535);
    const cap = new Cap();
    const bufSize = 10 * 1024 * 1024;
    const linkType = cap.open(device, filter, bufSize, buffer);
    cap.setMinBytes(0);

    captureState.running = true;
    captureState.device = device;
    captureState.filter = filter;
    captureState.packets = [];
    captureState.linkType = linkType;
    captureState.cap = cap;

    cap.on('packet', (nbytes, trunc) => {
      const packet = parsePacket(buffer.slice(0, nbytes));
      if (!packet) {
        return;
      }

      captureState.packets.unshift(packet);
      if (captureState.packets.length > 300) {
        captureState.packets.pop();
      }
    });

    res.json({ status: 'started' });
  } catch (error) {
    stopCapture();
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/capture/stop', (_req, res) => {
  if (!captureState.running) {
    return res.status(400).json({ error: 'No capture is currently running.' });
  }

  stopCapture();
  const summary = summarizePackets(captureState.packets);
  res.json({ status: 'stopped', summary });
});

app.get('/api/capture/status', (_req, res) => {
  res.json({
    running: captureState.running,
    device: captureState.device,
    filter: captureState.filter,
    packetCount: captureState.packets.length,
    packets: captureState.packets.slice(0, 20)
  });
});

app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Network analyzer running at http://localhost:${PORT}`);
});
