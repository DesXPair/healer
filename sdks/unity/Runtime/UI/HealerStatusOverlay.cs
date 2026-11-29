using Healer.Sdk.TelegramBridge;
using UnityEngine;

namespace Healer.Sdk.UI
{
    /// <summary>
    /// Synchronizes Stitch TMA theme tokens and exposes inline share triggers for Unity UI.
    /// </summary>
    public sealed class HealerStatusOverlay : MonoBehaviour
    {
        public Color PrimaryAccent { get; private set; } = new Color(0.306f, 0.871f, 0.639f, 1f); // #4edea3
        public Color SurfaceBackground { get; private set; } = new Color(0.020f, 0.078f, 0.141f, 1f); // #051424

        private void Start()
        {
            TelegramWebAppBridge.ReadyAndExpand();
        }

        public void ShareIncidentInline(string searchQuery)
        {
            TelegramWebAppBridge.TriggerHapticImpact("medium");
            TelegramWebAppBridge.LaunchInlineShare(searchQuery);
        }
    }
}
