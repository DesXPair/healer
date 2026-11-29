using System;
using Healer.Sdk.Core;
using UnityEngine;

namespace Healer.Sdk.PlatformIOS
{
    /// <summary>
    /// iOS memory pressure and lifecycle reporter integrated with HealerErrorReporter.
    /// </summary>
    public sealed class IOSCrashAdapter : MonoBehaviour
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
                new OutOfMemoryException("iOS device reported memory pressure warning."),
                "IOSMemoryWarning"
            );
        }

        private void OnDestroy()
        {
            Application.lowMemory -= OnLowMemory;
        }
    }
}
