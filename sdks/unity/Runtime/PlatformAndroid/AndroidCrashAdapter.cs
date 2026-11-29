using System;
using Healer.Sdk.Core;
using UnityEngine;

namespace Healer.Sdk.PlatformAndroid
{
    /// <summary>
    /// Android lifecycle and low-memory reporter integrated with HealerErrorReporter.
    /// </summary>
    public sealed class AndroidCrashAdapter : MonoBehaviour
    {
        private HealerErrorReporter _reporter;

        public void Initialize(HealerErrorReporter reporter)
        {
            _reporter = reporter;
            Application.lowMemory += OnLowMemory;
        }

        private void OnLowMemory()
        {
            _reporter?.ReportException(
                new OutOfMemoryException("Android device reported critical low memory warning."),
                "AndroidLowMemory"
            );
        }

        private void OnDestroy()
        {
            Application.lowMemory -= OnLowMemory;
        }
    }
}
