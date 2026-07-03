const sampleTraffic = `TCP 192.168.1.10 10.0.0.5 443
UDP 192.168.1.20 8.8.8.8 53
TCP 192.168.1.10 10.0.0.15 22
TCP 192.168.1.30 10.0.0.10 80
UDP 192.168.1.40 10.0.0.8 67`;

const input = document.getElementById('trafficInput');
const analyzeBtn = document.getElementById('analyzeBtn');
const status = document.getElementById('status');
const resultsPanel = document.getElementById('resultsPanel');
const totalPackets = document.getElementById('totalPackets');
const uniqueSources = document.getElementById('uniqueSources');
const uniqueDestinations = document.getElementById('uniqueDestinations');
const protocolList = document.getElementById('protocolList');
const portList = document.getElementById('portList');
const alertList = document.getElementById('alertList');

const deviceSelect = document.getElementById('deviceSelect');
const filterInput = document.getElementById('filterInput');
const startCaptureBtn = document.getElementById('startCaptureBtn');
const stopCaptureBtn = document.getElementById('stopCaptureBtn');
const captureStatus = document.getElementById('captureStatus');
const captureCount = document.getElementById('captureCount');
const captureSample = document.getElementById('captureSample');

let capturePollTimeout;
let liveCaptureAvailable = false;

input.value = sampleTraffic;

function setCaptureControlsEnabled(enabled) {
  deviceSelect.disabled = !enabled;
  filterInput.disabled = !enabled;
  startCaptureBtn.disabled = !enabled;
  if (!enabled) {
    stopCaptureBtn.hidden = true;
    startCaptureBtn.hidden = false;
  }
}

async function checkLiveCaptureAvailability() {
  try {
    const response = await fetch('/api/health');
    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || 'Unable to query backend');
    }

    liveCaptureAvailable = Boolean(data.liveCaptureAvailable);
    if (!liveCaptureAvailable) {
      setCaptureControlsEnabled(false);
      showCaptureStatus(
        'Live capture unavailable. Install Npcap/WinPcap and optional packet capture support to use this feature.',
        true
      );
    }

    return liveCaptureAvailable;
  } catch (error) {
    setCaptureControlsEnabled(false);
    showCaptureStatus(error.message, true);
    return false;
  }
}

function showStatus(message, isError = false) {
  status.textContent = message;
  status.style.color = isError ? '#ff7a7a' : '#9ca7c7';
}

function showCaptureStatus(message, isError = false) {
  captureStatus.textContent = message;
  captureStatus.style.color = isError ? '#ff7a7a' : '#9ca7c7';
}

async function analyzeTraffic() {
  showStatus('Analyzing…');
  resultsPanel.hidden = true;

  try {
    const response = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ traffic: input.value })
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || 'Request failed');
    }

    totalPackets.textContent = data.totalPackets;
    uniqueSources.textContent = data.uniqueSources;
    uniqueDestinations.textContent = data.uniqueDestinations;

    protocolList.innerHTML = Object.entries(data.protocols)
      .map(([name, count]) => `<li>${name}: ${count}</li>`)
      .join('');

    portList.innerHTML = data.topPorts
      .map(([port, count]) => `<li>Port ${port}: ${count}</li>`)
      .join('');

    alertList.innerHTML = data.suspiciousFlags.map((alert) => `<li>${alert}</li>`).join('');
    resultsPanel.hidden = false;
    showStatus('Analysis complete.');
  } catch (error) {
    showStatus(error.message, true);
  }
}

async function loadCaptureDevices() {
  if (!liveCaptureAvailable) {
    deviceSelect.innerHTML = '<option value="">Capture unavailable</option>';
    return;
  }

  showCaptureStatus('Loading capture devices…');

  try {
    const response = await fetch('/api/capture/devices');
    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || 'Unable to list devices');
    }

    deviceSelect.innerHTML = data.devices
      .map((device) => {
        const label = device.addresses.length
          ? `${device.description} (${device.addresses.map((addr) => addr.addr).join(', ')})`
          : device.description;
        return `<option value="${device.name}">${label}</option>`;
      })
      .join('');

    if (!data.devices.length) {
      deviceSelect.innerHTML = '<option value="">No interfaces found</option>';
      showCaptureStatus('No capture devices found.');
      return;
    }

    showCaptureStatus('Select an interface and press Start Capture.');
  } catch (error) {
    deviceSelect.innerHTML = '<option value="">Capture unavailable</option>';
    showCaptureStatus(error.message, true);
  }
}

function renderCapturePackets(packets) {
  captureCount.textContent = packets.length;

  captureSample.innerHTML = packets
    .map(
      (packet) =>
        `<li>${packet.protocol} ${packet.source} → ${packet.destination} : ${packet.port || 'n/a'}</li>`
    )
    .join('');
}

async function updateCaptureStatus() {
  try {
    const response = await fetch('/api/capture/status');
    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || 'Unable to get capture status');
    }

    if (data.running) {
      showCaptureStatus(`Capturing on ${data.device}. ${data.packetCount} packets captured.`);
      startCaptureBtn.hidden = true;
      stopCaptureBtn.hidden = false;
      renderCapturePackets(data.packets);
      capturePollTimeout = setTimeout(updateCaptureStatus, 1500);
    } else {
      showCaptureStatus('Capture stopped. Load devices to start again.');
      startCaptureBtn.hidden = false;
      stopCaptureBtn.hidden = true;
      renderCapturePackets(data.packets || []);
      if (capturePollTimeout) {
        clearTimeout(capturePollTimeout);
      }
    }
  } catch (error) {
    showCaptureStatus(error.message, true);
  }
}

async function startCapture() {
  const device = deviceSelect.value;
  const filter = filterInput.value.trim();

  if (!device) {
    showCaptureStatus('Select a network interface before starting capture.', true);
    return;
  }

  showCaptureStatus('Starting capture…');

  try {
    const response = await fetch('/api/capture/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ device, filter })
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || 'Could not start capture');
    }

    await updateCaptureStatus();
  } catch (error) {
    showCaptureStatus(error.message, true);
  }
}

async function stopCapture() {
  showCaptureStatus('Stopping capture…');

  try {
    const response = await fetch('/api/capture/stop', {
      method: 'POST'
    });
    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || 'Could not stop capture');
    }

    renderCapturePackets(data.summary?.sample || []);
    captureCount.textContent = data.summary?.totalPackets || '0';
    showCaptureStatus(`Capture stopped. ${data.summary?.totalPackets || 0} packets captured.`);
    startCaptureBtn.hidden = false;
    stopCaptureBtn.hidden = true;
    if (capturePollTimeout) {
      clearTimeout(capturePollTimeout);
    }
  } catch (error) {
    showCaptureStatus(error.message, true);
  }
}

analyzeBtn.addEventListener('click', analyzeTraffic);
startCaptureBtn.addEventListener('click', startCapture);
stopCaptureBtn.addEventListener('click', stopCapture);
window.addEventListener('load', async () => {
  analyzeTraffic();
  const liveEnabled = await checkLiveCaptureAvailability();
  setCaptureControlsEnabled(liveEnabled);
  await loadCaptureDevices();
  updateCaptureStatus();
});
