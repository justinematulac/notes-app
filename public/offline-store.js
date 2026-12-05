(function () {
  const DB_NAME = 'notes-app-offline';
  const DB_VERSION = 1;
  let nextId = -Date.now();
  let database;

  function openDatabase() {
    if (database) return database;
    database = new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains('notes')) {
          db.createObjectStore('notes', { keyPath: ['username', 'id'] });
        }
        if (!db.objectStoreNames.contains('queue')) {
          db.createObjectStore('queue', { keyPath: 'queueId', autoIncrement: true });
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    return database;
  }

  async function transaction(storeName, mode, action) {
    const db = await openDatabase();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, mode);
      const store = tx.objectStore(storeName);
      let result;
      try {
        result = action(store);
      } catch (error) {
        reject(error);
        return;
      }
      tx.oncomplete = () => resolve(result && result.result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error('Offline storage transaction aborted'));
    });
  }

  async function getAll(storeName) {
    const db = await openDatabase();
    return new Promise((resolve, reject) => {
      const request = db.transaction(storeName, 'readonly').objectStore(storeName).getAll();
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }

  window.OfflineStore = {
    nextLocalId() {
      nextId -= 1;
      return nextId;
    },
    getRememberedUser() {
      try { return localStorage.getItem('notesAppOfflineUser') || ''; } catch (_) { return ''; }
    },
    rememberUser(username) {
      try { localStorage.setItem('notesAppOfflineUser', username); } catch (error) { throw error; }
    },
    forgetUser() {
      try { localStorage.removeItem('notesAppOfflineUser'); } catch (error) { throw error; }
    },
    async getNotes(username) {
      return (await getAll('notes')).filter((note) => note.username === username);
    },
    async putNote(username, note) {
      return transaction('notes', 'readwrite', (store) =>
        store.put({ ...note, username }));
    },
    async mergeNotes(username, notes) {
      const db = await openDatabase();
      return new Promise((resolve, reject) => {
        const tx = db.transaction('notes', 'readwrite');
        const store = tx.objectStore('notes');
        notes.forEach((note) => store.put({ ...note, username }));
        tx.oncomplete = resolve;
        tx.onerror = () => reject(tx.error);
      });
    },
    async deleteNote(username, id) {
      return transaction('notes', 'readwrite', (store) => store.delete([username, id]));
    },
    async enqueue(username, operation) {
      const db = await openDatabase();
      return new Promise((resolve, reject) => {
        const tx = db.transaction('queue', 'readwrite');
        const store = tx.objectStore('queue');
        const request = store.getAll();
        request.onsuccess = () => {
          const items = request.result.filter((item) => item.username === username);
          const noteId = operation.note && operation.note.id;
          if (operation.type === 'update') {
            const create = items.find((item) =>
              item.type === 'create' && item.note.id === noteId);
            if (create) {
              store.put({ ...create, note: operation.note });
              return;
            }
            const pending = items.find((item) =>
              item.type === 'update' && item.note.id === noteId);
            if (pending) {
              store.put({ ...pending, note: operation.note });
              return;
            }
          }
          if (operation.type === 'delete' && operation.id < 0) {
            const create = items.find((item) =>
              item.type === 'create' && item.note.id === operation.id);
            if (create) {
              items.filter((item) => item.note && item.note.id === operation.id)
                .forEach((item) => store.delete(item.queueId));
              return;
            }
          }
          store.add({ ...operation, username });
        };
        tx.oncomplete = resolve;
        tx.onerror = () => reject(tx.error);
      });
    },
    async getQueue(username) {
      return (await getAll('queue'))
        .filter((item) => item.username === username)
        .sort((a, b) => a.queueId - b.queueId);
    },
    async removeQueueItem(queueId) {
      return transaction('queue', 'readwrite', (store) => store.delete(queueId));
    },
    async remapNoteId(username, oldId, newId) {
      const db = await openDatabase();
      return new Promise((resolve, reject) => {
        const tx = db.transaction(['notes', 'queue'], 'readwrite');
        const notes = tx.objectStore('notes');
        const queue = tx.objectStore('queue');
        const oldNote = notes.get([username, oldId]);
        const queued = queue.getAll();
        tx.onerror = () => reject(tx.error);
        tx.oncomplete = resolve;
        oldNote.onsuccess = () => {
          if (oldNote.result) {
            notes.delete([username, oldId]);
            notes.put({ ...oldNote.result, id: newId });
          }
        };
        queued.onsuccess = () => {
          for (const item of queued.result.filter((entry) => entry.username === username)) {
            let changed = false;
            if (item.note && item.note.id === oldId) {
              item.note = { ...item.note, id: newId };
              changed = true;
            }
            if (item.id === oldId) {
              item.id = newId;
              changed = true;
            }
            if (Array.isArray(item.ids)) {
              item.ids = item.ids.map((id) => id === oldId ? newId : id);
              changed = true;
            }
            if (changed) queue.put(item);
          }
        };
      });
    },
  };
})();
