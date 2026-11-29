mergeInto(LibraryManager.library, {
  Healer_TgReady: function () {
    if (window.Telegram && window.Telegram.WebApp) {
      window.Telegram.WebApp.ready();
      window.Telegram.WebApp.expand();
    }
  },

  Healer_TgGetInitData: function () {
    var str = (window.Telegram && window.Telegram.WebApp && window.Telegram.WebApp.initData)
      ? String(window.Telegram.WebApp.initData)
      : "";
    var len = lengthBytesUTF8(str) + 1;
    var ptr = _malloc(len);
    stringToUTF8(str, ptr, len);
    return ptr;
  },

  Healer_TgGetThemeJson: function () {
    var theme = (window.Telegram && window.Telegram.WebApp && window.Telegram.WebApp.themeParams)
      ? window.Telegram.WebApp.themeParams
      : {};
    var str = JSON.stringify(theme);
    var len = lengthBytesUTF8(str) + 1;
    var ptr = _malloc(len);
    stringToUTF8(str, ptr, len);
    return ptr;
  },

  Healer_TgHapticImpact: function (stylePtr) {
    var style = UTF8ToString(stylePtr) || "light";
    if (window.Telegram && window.Telegram.WebApp && window.Telegram.WebApp.HapticFeedback) {
      window.Telegram.WebApp.HapticFeedback.impactOccurred(style);
    }
  },

  Healer_TgSwitchInlineQuery: function (queryPtr) {
    var query = UTF8ToString(queryPtr) || "";
    if (window.Telegram && window.Telegram.WebApp && window.Telegram.WebApp.switchInlineQuery) {
      window.Telegram.WebApp.switchInlineQuery(query, ["users", "groups", "channels"]);
    }
  },

  Healer_TgCloudStorageSet: function (keyPtr, valuePtr) {
    var key = UTF8ToString(keyPtr);
    var val = UTF8ToString(valuePtr);
    if (window.Telegram && window.Telegram.WebApp && window.Telegram.WebApp.CloudStorage) {
      window.Telegram.WebApp.CloudStorage.setItem(key, val);
    }
  }
});
