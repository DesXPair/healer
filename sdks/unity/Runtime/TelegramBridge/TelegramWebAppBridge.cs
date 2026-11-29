using System;
using System.Runtime.InteropServices;

namespace Healer.Sdk.TelegramBridge
{
    /// <summary>
    /// Cross-platform bridge to Telegram.WebApp JS SDK in WebGL builds,
    /// with safe no-op fallbacks on Android, iOS, and Unity Editor.
    /// </summary>
    public static class TelegramWebAppBridge
    {
#if UNITY_WEBGL && !UNITY_EDITOR
        [DllImport("__Internal")] private static extern void Healer_TgReady();
        [DllImport("__Internal")] private static extern string Healer_TgGetInitData();
        [DllImport("__Internal")] private static extern string Healer_TgGetThemeJson();
        [DllImport("__Internal")] private static extern void Healer_TgHapticImpact(string style);
        [DllImport("__Internal")] private static extern void Healer_TgSwitchInlineQuery(string query);
        [DllImport("__Internal")] private static extern void Healer_TgCloudStorageSet(string key, string value);
#endif

        public static void ReadyAndExpand()
        {
#if UNITY_WEBGL && !UNITY_EDITOR
            Healer_TgReady();
#endif
        }

        public static string GetInitData()
        {
#if UNITY_WEBGL && !UNITY_EDITOR
            return Healer_TgGetInitData() ?? string.Empty;
#else
            return Environment.GetEnvironmentVariable("TELEGRAM_TEST_INIT_DATA") ?? string.Empty;
#endif
        }

        public static string GetThemeParamsJson()
        {
#if UNITY_WEBGL && !UNITY_EDITOR
            return Healer_TgGetThemeJson() ?? "{}";
#else
            return "{}";
#endif
        }

        public static void TriggerHapticImpact(string style = "light")
        {
#if UNITY_WEBGL && !UNITY_EDITOR
            Healer_TgHapticImpact(style);
#endif
        }

        public static void LaunchInlineShare(string query)
        {
#if UNITY_WEBGL && !UNITY_EDITOR
            Healer_TgSwitchInlineQuery(query ?? string.Empty);
#endif
        }

        public static void SaveCloudValue(string key, string value)
        {
#if UNITY_WEBGL && !UNITY_EDITOR
            Healer_TgCloudStorageSet(key, value);
#endif
        }
    }
}
