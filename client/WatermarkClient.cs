using System;
using System.ServiceProcess;
using NetGuard.Service;

namespace NetGuard.Client
{
    public static class ClientMain
    {
        // Return codes retained for the merged client: 0 success, 10 non-admin,
        // 11 UNC/path failure, and 12 usage/missing argument.
        [STAThread]
        public static int Main(string[] args)
        {
            string mode = args != null && args.Length > 0 ? args[0] : null;
            if (mode == "--service") return RunService();

            if (mode == "/verifyplain")
            {
                if (args.Length < 2)
                {
                    Console.Error.WriteLine("usage: WatermarkClient.exe /verifyplain <plain>");
                    return 12;
                }
                // Task 1 tool-mode stub. Task 3 reconnects the existing Guard logic.
                Console.WriteLine("NO");
                return 0;
            }

            // Task 1 session-mode stub. Task 2 installs the real Overlay bootstrap.
            Console.WriteLine("WatermarkClient session-mode skeleton");
            return 0;
        }

        private static int RunService()
        {
            ServiceBase.Run(new ServiceBase[]
            {
                new WatermarkWindowsService()
            });
            return 0;
        }
    }
}
