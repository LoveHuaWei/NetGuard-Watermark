// ============================================================================
// NetGuard 单文件安装程序（v2.28）
//   - 图形界面选择安装目录（默认 D:\NetGuardWatermark，可选其它非系统盘）
//   - 内嵌 3 个 exe + 3 个 config + install/uninstall/diagnose/export 脚本
//   - 调用 install.cmd /silent /elevated /dest:<目录>
//   - 安装后主动启动 Overlay/Guard，并校验 SYSTEM 服务与 Overlay 进程
//   目标：Windows XP SP3 / Win7 / Win10 / Win11，.NET Framework 3.5
// ============================================================================
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

namespace NetGuard.Setup
{
    internal static class Program
    {
        internal const string ProductName = "NetGuard 水印客户端";
        internal const string Version = "2.28";
        internal const string ServiceName = "NetGuardWatermarkService";

        [STAThread]
        private static void Main()
        {
            try
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new InstallForm());
            }
            catch (Exception ex)
            {
                MessageBox.Show("安装程序异常：" + ex.Message, ProductName,
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        internal static string ReadInstallPath()
        {
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\NetGuard"))
                {
                    if (k == null) return null;
                    return k.GetValue("InstallPath", null) as string;
                }
            }
            catch { return null; }
        }

        internal static bool ServiceExists()
        {
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services\" + ServiceName))
                {
                    return k != null;
                }
            }
            catch { return false; }
        }

        internal static int CountProcess(string name)
        {
            try { return Process.GetProcessesByName(name).Length; }
            catch { return 0; }
        }

        internal static void ExtractPayload(string dir)
        {
            Assembly asm = Assembly.GetExecutingAssembly();
            string[] names = asm.GetManifestResourceNames();
            for (int i = 0; i < names.Length; i++)
            {
                string name = names[i];
                string fileName = name;
                if (name.StartsWith("NetGuard.Setup.", StringComparison.OrdinalIgnoreCase))
                    fileName = name.Substring("NetGuard.Setup.".Length);
                string path = Path.Combine(dir, fileName);
                using (Stream src = asm.GetManifestResourceStream(name))
                {
                    if (src == null) continue;
                    using (FileStream dst = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))
                    {
                        byte[] buf = new byte[81920];
                        int n;
                        while ((n = src.Read(buf, 0, buf.Length)) > 0) dst.Write(buf, 0, n);
                    }
                }
            }
        }

        internal static int RunAndWait(string exe, string args, string workDir, string installDir, bool startUi)
        {
            ProcessStartInfo psi = new ProcessStartInfo(exe, args);
            psi.WorkingDirectory = workDir;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.WindowStyle = ProcessWindowStyle.Hidden;
            // /silent 下 install.cmd 默认不启动 UI（SYSTEM 会话 0 不可见）；
            // 本 Setup 是管理员在交互式会话里运行的，显式要求安装器补启水印进程。
            if (startUi) psi.EnvironmentVariables["NG_INSTALL_UI"] = "1";
            using (Process p = Process.Start(psi))
            {
                if (p == null) return -1;
                p.WaitForExit();
                return p.ExitCode;
            }
        }

        internal static string ReadTail(string path, int maxChars)
        {
            try
            {
                if (!File.Exists(path)) return "(日志尚未生成)";
                string text = File.ReadAllText(path, Encoding.Default);
                if (text.Length <= maxChars) return text;
                return text.Substring(text.Length - maxChars);
            }
            catch { return "(日志读取失败)"; }
        }
    }

    internal sealed class InstallForm : Form
    {
        private readonly TextBox _txtDir;
        private readonly Button _btnBrowse;
        private readonly Button _btnInstall;
        private readonly Button _btnCancel;
        private readonly CheckBox _chkStartUi;
        private readonly Label _lblStatus;
        private readonly ProgressBar _bar;
        private readonly BackgroundWorker _worker;
        private string _tempDir;
        private string _installCmd;
        private string _targetDir;

        internal InstallForm()
        {
            string installed = Program.ReadInstallPath();
            bool existing = !string.IsNullOrEmpty(installed) &&
                            File.Exists(Path.Combine(installed, "WatermarkOverlay.exe"));

            Text = Program.ProductName + " 安装程序 v" + Program.Version;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(620, 330);
            Font = SystemFonts.MessageBoxFont;

            Label title = new Label();
            title.Text = Program.ProductName + "  v" + Program.Version;
            title.Font = new Font(Font.FontFamily, 13F, FontStyle.Bold);
            title.AutoSize = true;
            title.Location = new Point(18, 14);
            Controls.Add(title);

            Label tip = new Label();
            tip.Text = existing
                ? "检测到已安装版本，将修复/升级安装（保留 data 中的截图证据）。"
                : "选择安装目录后安装。客户端不会在桌面/托盘放常驻图标，水印由系统服务自动启动。";
            tip.AutoSize = false;
            tip.Location = new Point(20, 46);
            tip.Size = new Size(580, 38);
            Controls.Add(tip);

            Label lblDir = new Label();
            lblDir.Text = "安装目录：";
            lblDir.AutoSize = true;
            lblDir.Location = new Point(20, 98);
            Controls.Add(lblDir);

            _txtDir = new TextBox();
            _txtDir.Location = new Point(95, 94);
            _txtDir.Size = new Size(420, 23);
            _txtDir.Text = existing ? installed : FindDefaultInstallDir();
            Controls.Add(_txtDir);

            _btnBrowse = new Button();
            _btnBrowse.Text = "浏览...";
            _btnBrowse.Location = new Point(522, 92);
            _btnBrowse.Size = new Size(78, 27);
            _btnBrowse.Click += BrowseClicked;
            Controls.Add(_btnBrowse);

            Label lblHint = new Label();
            lblHint.Text = "建议放在 D 盘等非系统盘；截图、Vault、日志、备份都会放在该目录的 data 子目录，不写 C 盘。";
            lblHint.AutoSize = false;
            lblHint.Location = new Point(20, 126);
            lblHint.Size = new Size(580, 34);
            Controls.Add(lblHint);

            _chkStartUi = new CheckBox();
            _chkStartUi.Text = "安装完成后立即启动水印（推荐）";
            _chkStartUi.Checked = true;
            _chkStartUi.AutoSize = true;
            _chkStartUi.Location = new Point(20, 166);
            Controls.Add(_chkStartUi);

            _lblStatus = new Label();
            _lblStatus.Text = existing ? "将执行修复/升级安装。" : "准备安装。";
            _lblStatus.AutoSize = false;
            _lblStatus.Location = new Point(20, 198);
            _lblStatus.Size = new Size(580, 24);
            Controls.Add(_lblStatus);

            _bar = new ProgressBar();
            _bar.Location = new Point(20, 226);
            _bar.Size = new Size(580, 16);
            _bar.Style = ProgressBarStyle.Marquee;
            _bar.MarqueeAnimationSpeed = 0;
            Controls.Add(_bar);

            _btnInstall = new Button();
            _btnInstall.Text = existing ? "修复 / 升级" : "安装";
            _btnInstall.Location = new Point(426, 276);
            _btnInstall.Size = new Size(100, 32);
            _btnInstall.Click += InstallClicked;
            Controls.Add(_btnInstall);

            _btnCancel = new Button();
            _btnCancel.Text = "退出";
            _btnCancel.Location = new Point(532, 276);
            _btnCancel.Size = new Size(68, 32);
            _btnCancel.Click += delegate { Close(); };
            Controls.Add(_btnCancel);

            AcceptButton = _btnInstall;
            CancelButton = _btnCancel;

            _worker = new BackgroundWorker();
            _worker.DoWork += WorkerDoWork;
            _worker.RunWorkerCompleted += WorkerCompleted;
        }

        private void BrowseClicked(object sender, EventArgs e)
        {
            using (FolderBrowserDialog dlg = new FolderBrowserDialog())
            {
                dlg.Description = "选择 NetGuard 安装目录（建议 D 盘非系统盘）";
                dlg.ShowNewFolderButton = true;
                try
                {
                    string current = _txtDir.Text.Trim();
                    if (Directory.Exists(current)) dlg.SelectedPath = current;
                }
                catch { }
                if (dlg.ShowDialog(this) == DialogResult.OK && !string.IsNullOrEmpty(dlg.SelectedPath))
                    _txtDir.Text = dlg.SelectedPath;
            }
        }

        private void InstallClicked(object sender, EventArgs e)
        {
            string error;
            string dir;
            if (!TryNormalizeDir(_txtDir.Text, out dir, out error))
            {
                MessageBox.Show(this, error, Program.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            _txtDir.Text = dir;
            if (File.Exists(Path.Combine(dir, "WatermarkOverlay.exe")))
            {
                if (MessageBox.Show(this, "该目录已有 NetGuard，将执行修复/升级安装。是否继续？",
                    Program.ProductName, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                    return;
            }

            try
            {
                Directory.CreateDirectory(dir);
                string probe = Path.Combine(dir, ".ng_setup_write_test.tmp");
                File.WriteAllText(probe, "ok");
                File.Delete(probe);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "安装目录不可写：\n" + dir + "\n\n" + ex.Message,
                    Program.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            _targetDir = dir;
            SetBusy(true, "正在准备安装文件...");
            try
            {
                _tempDir = Path.Combine(Path.GetTempPath(), "NetGuardSetup_" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(_tempDir);
                Program.ExtractPayload(_tempDir);
                _installCmd = Path.Combine(_tempDir, "install.cmd");
                if (!File.Exists(_installCmd))
                {
                    SetBusy(false, "安装包损坏。");
                    MessageBox.Show(this, "安装包损坏：缺少 install.cmd。", Program.ProductName,
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }
                _worker.RunWorkerAsync(new object[] { dir, _chkStartUi.Checked });
            }
            catch (Exception ex)
            {
                SetBusy(false, "准备安装失败。");
                MessageBox.Show(this, "准备安装失败：" + ex.Message, Program.ProductName,
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void WorkerDoWork(object sender, DoWorkEventArgs e)
        {
            object[] args = (object[])e.Argument;
            string dir = (string)args[0];
            bool startUi = (bool)args[1];
            string cmdArgs = "/c \"\"" + _installCmd + "\" /silent /elevated /dest:\"" + dir + "\"\"";
            e.Result = Program.RunAndWait("cmd.exe", cmdArgs, _tempDir, dir, startUi);
        }

        private void WorkerCompleted(object sender, RunWorkerCompletedEventArgs e)
        {
            if (e.Error != null)
            {
                SetBusy(false, "安装失败。");
                MessageBox.Show(this, "安装过程异常：" + e.Error.Message, Program.ProductName,
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            int exitCode = (int)e.Result;
            string log = Path.Combine(Path.GetTempPath(), "NetGuard_install.log");
            if (exitCode != 0)
            {
                SetBusy(false, "安装未完成（退出码 " + exitCode + "）。");
                MessageBox.Show(this,
                    "安装未完成（退出码 " + exitCode + "）。\n\n日志：" + log + "\n\n" + Program.ReadTail(log, 3500),
                    Program.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            // install.cmd 返回 0 不等于水印真的起来了；必须验证服务与 Overlay。
            System.Threading.Thread.Sleep(2000);
            if (!Program.ServiceExists())
            {
                SetBusy(false, "安装脚本返回成功，但服务未注册。");
                MessageBox.Show(this,
                    "安装脚本返回成功，但 NetGuard 系统服务没有注册成功，所以不会显示水印。\n\n" +
                    "请把安装日志发给管理员：\n" + log + "\n\n" + Program.ReadTail(log, 3500),
                    Program.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            int overlay = Program.CountProcess("WatermarkOverlay");
            if (overlay == 0)
            {
                SetBusy(false, "服务已安装，但水印进程未启动。");
                MessageBox.Show(this,
                    "服务已安装，但水印进程没有启动。\n\n" +
                    "已安装目录：" + _targetDir + "\n" +
                    "请手动运行：" + Path.Combine(_targetDir, "WatermarkOverlay.exe") + "\n\n" +
                    "若手动运行能看到水印，说明是服务拉起进程的问题，请把日志发给管理员：\n" + log,
                    Program.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            SetBusy(false, "安装完成，水印已启动。");
            _bar.MarqueeAnimationSpeed = 0;
            DialogResult r = MessageBox.Show(this,
                "安装完成，水印已启动。\n\n" +
                "安装目录：" + _targetDir + "\n" +
                "客户端数据目录：" + Path.Combine(_targetDir, "data") + "\n" +
                "截图证据不会写 C 盘。\n\n是否打开安装目录？",
                Program.ProductName + " v" + Program.Version,
                MessageBoxButtons.YesNo, MessageBoxIcon.Information);
            try { Directory.Delete(_tempDir, true); } catch { }
            if (r == DialogResult.Yes)
            {
                try { Process.Start("explorer.exe", "\"" + _targetDir + "\""); }
                catch { }
            }
            Close();
        }

        private void SetBusy(bool busy, string status)
        {
            _btnInstall.Enabled = !busy;
            _btnBrowse.Enabled = !busy;
            _btnCancel.Enabled = !busy;
            _txtDir.Enabled = !busy;
            _chkStartUi.Enabled = !busy;
            _bar.MarqueeAnimationSpeed = busy ? 30 : 0;
            _lblStatus.Text = status;
            Cursor = busy ? Cursors.WaitCursor : Cursors.Default;
            Application.DoEvents();
        }

        private static bool TryNormalizeDir(string input, out string dir, out string error)
        {
            dir = null;
            error = null;
            string text = (input == null ? "" : input.Trim());
            if (text.Length == 0)
            {
                error = "安装目录不能为空。";
                return false;
            }
            try
            {
                string full = Path.GetFullPath(text);
                string root = Path.GetPathRoot(full);
                if (string.Equals(full.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                {
                    error = "不能直接安装到盘符根目录，请使用类似 D:\\NetGuardWatermark 的目录。";
                    return false;
                }
                if (full.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
                {
                    error = "安装目录包含非法字符。";
                    return false;
                }
                dir = full.TrimEnd('\\');
                return true;
            }
            catch (Exception ex)
            {
                error = "安装目录无效：" + ex.Message;
                return false;
            }
        }

        private static string FindDefaultInstallDir()
        {
            string systemDrive = Path.GetPathRoot(Environment.SystemDirectory).TrimEnd('\\');
            string[] drives = new string[] { "D", "E", "F", "G", "H", "I", "J" };
            for (int i = 0; i < drives.Length; i++)
            {
                if (string.Equals(drives[i], systemDrive, StringComparison.OrdinalIgnoreCase)) continue;
                string root = drives[i] + ":\\";
                if (!Directory.Exists(root)) continue;
                string candidate = Path.Combine(root, "NetGuardWatermark");
                try
                {
                    Directory.CreateDirectory(candidate);
                    string probe = Path.Combine(candidate, ".ng_probe.tmp");
                    File.WriteAllText(probe, "ok");
                    File.Delete(probe);
                    return candidate;
                }
                catch { }
            }
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "NetGuardWatermark");
        }
    }
}
