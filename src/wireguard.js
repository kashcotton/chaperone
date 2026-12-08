const SCRIPT_HOOKS = new Set(['preup', 'postup', 'predown', 'postdown']);
const MAX_SIZE = 16384;

function isOn(value) {
  return /^(on|true|yes|[1-9]\d*)$/i.test(String(value).trim());
}

function readOption(comment) {
  const match = comment.match(/^(.+?)\s*=\s*(.+)$/);
  if (!match) return null;
  return { name: match[1].trim().toLowerCase(), value: match[2].trim() };
}

export function parseWireGuardConfig(rawText) {
  if (typeof rawText !== 'string') {
    return { valid: false, error: 'The config has to be plain text.' };
  }

  const normalized = rawText.replace(/^﻿/, '').replace(/\r\n?/g, '\n').trim();
  if (!normalized) {
    return { valid: false, error: 'That file is empty.' };
  }
  if (normalized.length > MAX_SIZE) {
    return { valid: false, error: 'That file is too big to be a WireGuard config (16 KB max).' };
  }
  if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/.test(normalized)) {
    return { valid: false, error: 'That file has binary data in it, so it isn’t a WireGuard config.' };
  }

  let section = null;
  let hasInterface = false;
  let hasPeer = false;
  let hasPrivateKey = false;
  let hasPublicKey = false;
  let endpoint = '';
  let dns = '';
  let address = '';
  let serverHint = '';
  let keyNameHint = '';
  let netShield = 0;
  let moderateNat = false;
  let portForwarding = false;

  for (const rawLine of normalized.split('\n')) {
    const line = rawLine.trim();
    if (!line) continue;

    if (line.startsWith('#')) {
      const comment = line.replace(/^#+\s*/, '').trim();
      const option = readOption(comment);

      if (!keyNameHint && /^key for\s+/i.test(comment)) {
        keyNameHint = comment.replace(/^key for\s+/i, '').trim();
      } else if (option) {
        if (option.name === 'netshield') netShield = Number.parseInt(option.value, 10) || 0;
        else if (option.name.startsWith('moderate nat')) moderateNat = isOn(option.value);
        else if (option.name.startsWith('nat-pmp') || option.name.includes('port forwarding')) portForwarding = isOn(option.value);
      } else if (!serverHint && /^[A-Z]{2}(-[A-Z0-9]+)?#\d+/i.test(comment)) {
        serverHint = comment.split(/\s+/)[0];
      } else if (!serverHint && /proton/i.test(comment) && comment.length < 64) {
        serverHint = comment;
      }
      continue;
    }

    const sectionMatch = line.match(/^\[([^\]]+)\]$/);
    if (sectionMatch) {
      section = sectionMatch[1].trim().toLowerCase();
      if (section === 'interface') hasInterface = true;
      if (section === 'peer') hasPeer = true;
      continue;
    }

    const eqIdx = line.indexOf('=');
    if (eqIdx === -1) continue;

    const key = line.slice(0, eqIdx).trim().toLowerCase();
    const value = line.slice(eqIdx + 1).trim();

    if (SCRIPT_HOOKS.has(key)) {
      return {
        valid: false,
        error: `This file has a "${line.slice(0, eqIdx).trim()}" command in it. Proton never puts scripts in its configs, so Chaperone won’t pass it on to your family.`,
      };
    }

    if (section === 'interface') {
      if (key === 'privatekey' && value.length >= 32) hasPrivateKey = true;
      if (key === 'dns') dns = value;
      if (key === 'address') address = value;
    } else if (section === 'peer') {
      if (key === 'publickey' && value.length >= 32) hasPublicKey = true;
      if (key === 'endpoint') endpoint = value;
    }
  }

  if (!hasInterface || !hasPeer) {
    return {
      valid: false,
      error: 'This is missing its [Interface] or [Peer] section. Download the WireGuard config from Proton again.',
    };
  }
  if (!hasPrivateKey) return { valid: false, error: 'There’s no PrivateKey in the [Interface] section.' };
  if (!hasPublicKey) return { valid: false, error: 'There’s no server PublicKey in the [Peer] section.' };
  if (!endpoint) return { valid: false, error: 'There’s no server Endpoint in the [Peer] section.' };

  const features = [];
  if (netShield > 0) features.push('NetShield');
  if (portForwarding) features.push('Port forwarding');
  if (moderateNat) features.push('Moderate NAT');

  const warnings = [];
  if (portForwarding && moderateNat) {
    warnings.push('Proton says port forwarding and Moderate NAT can’t be used together. Make a new config with only one of them turned on.');
  }

  return {
    valid: true,
    normalized,
    metadata: { endpoint, dns, address, serverHint, keyNameHint, features, portForwarding, netShield, moderateNat },
    warnings,
  };
}
