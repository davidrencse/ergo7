const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('reid', Object.freeze({
  initialize: () => ipcRenderer.invoke('reid:initialize'),
  chooseFile: kind => ipcRenderer.invoke('reid:choose-file', kind),
  analyze: options => ipcRenderer.invoke('reid:analyze', options),
  runDemo: options => ipcRenderer.invoke('reid:demo', options),
  cancel: () => ipcRenderer.invoke('reid:cancel'),
  history: () => ipcRenderer.invoke('reid:history'),
  openCase: id => ipcRenderer.invoke('reid:open-case', id),
  openInventory: () => ipcRenderer.invoke('reid:open-inventory'),
  exportCase: options => ipcRenderer.invoke('reid:export', options),
  onProgress: callback => {
    const listener = (_, event) => callback(event);
    ipcRenderer.on('reid:progress', listener);
    return () => ipcRenderer.removeListener('reid:progress', listener);
  },
}));
