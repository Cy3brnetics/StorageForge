'use strict';
/* Shared workload lifecycle action descriptors for /workloads (workloads.js) and Infra -> Workloads (infraview.js).
   Returns [{label, danger, type, host, params, step}] with no DOM; each caller opens the step in its own review/staging UI. */

function wlStep(type, host, params) {
  return { type, host, params };
}

/* The actions of one workload as {label, danger, type, host, params, step}, by runtime.
   Steps carry only the fields that identify the target: the review / staging form fills the rest. */
function wlActions(w) {
  if (!w || w.source === 'api') return [];               // API-only guests have no SSH host steps
  if (w.runtime === 'podman' && w.user) return [];       // a rootless container is the user's: the steps run as root and cannot see it
  if (w.state === 'defined') return [];                  // a defined Quadlet unit file has no running container object for podman start/stop/remove
  if (w.kind === 'pod' || w.kind === 'kube') return [];  // a Quadlet pod or kube is its systemd unit: podman start/stop take containers, and the unit would start them again
  const { host, runtime: rt, name } = w;
  if (!host || !name) return [];
  const item = (label, type, params, danger = false) => ({ label, danger, type, host, params, step: wlStep(type, host, params) });
  const act = (label, action) => item(label, 'workload-action', { runtime: rt, name, action });
  const rm = (type, runtime = rt) => item('Remove…', type, { runtime, name }, true);
  if (rt === 'docker' || rt === 'podman') {
    return [act('Start', 'start'), act('Stop', 'stop'), act('Restart', 'restart'),
      ...(w.stack ? [item('Update images', 'image-update', { runtime: rt, stack: w.stack })] : []), rm('workload-remove')];
  }
  if (rt === 'libvirt') {
    return [act('Start', 'start'), act('Stop', 'stop'), act('Force off', 'force-off'), act('Snapshot', 'snapshot'),
      item('Edit…', 'vm-edit', { name }), item('Snapshots…', 'vm-snapshot', { name }), rm('workload-remove')];
  }
  if (rt === 'incus') return [act('Start', 'start'), act('Stop', 'stop'), act('Restart', 'restart'), act('Force off', 'force-off'), rm('workload-remove')];
  if (rt === 'lxc') return [act('Start', 'start'), act('Stop', 'stop'), act('Restart', 'restart'), act('Force off', 'force-off'), act('Snapshot', 'snapshot'), rm('managed-workload-remove')];
  if (rt === 'proxmox') {
    if (w.vmid == null) return [];
    const kind = w.kind === 'vm' ? 'qemu' : 'lxc';
    const pve = (label, action) => item(label, 'pve-action', { kind, vmid: String(w.vmid), name, action });
    return [pve('Start', 'start'), pve('Shut down', 'shutdown'), pve('Stop', 'stop'), pve('Reboot', 'reboot'), pve('Snapshot', 'snapshot'),
      item('Remove…', 'pve-remove', { kind, vmid: String(w.vmid), name }, true)];
  }
  return [];
}
