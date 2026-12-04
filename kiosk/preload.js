const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('electronAPI', {
  onSecurityEvent: (callback) => ipcRenderer.on('security-event', (_event, value) => callback(value)),
  reportRendererReady: () => ipcRenderer.send('renderer-ready'),
  exitTerminal: () => ipcRenderer.send('exit-terminal'),
  completeExam: () => ipcRenderer.send('exam-completed'),
  getAppInfo: () => ({ platform: process.platform, version: process.versions.electron })
  ,encryptLocalState: (plaintext) => ipcRenderer.invoke('secure-encrypt', plaintext)
  ,decryptLocalState: (encoded) => ipcRenderer.invoke('secure-decrypt', encoded)
});
