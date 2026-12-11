// 右键菜单：把选中的文本交给 popup 解析。全部数据留在本机。

const MENU_ID = 'jwt-decode-selection';

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: MENU_ID,
      title: '解析选中的 JWT',
      contexts: ['selection'],
    });
  });
  chrome.action.setBadgeText({ text: '' });
});

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId !== MENU_ID || !info.selectionText) return;
  chrome.storage.session.set({ pendingText: info.selectionText }, () => {
    chrome.action.setBadgeBackgroundColor({ color: '#2563eb' });
    chrome.action.setBadgeText({ text: 'JWT' });
  });
});
