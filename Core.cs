using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

namespace USBShield
{
    public class UsbDevice
    {
        public string Name, Id, Vid, Pid, Serial, Status;
        public bool System;
    }

    public class Allowed
    {
        public int id;
        public string name, vid, pid, serial, instance_id, created_at;
    }

    public class LogEntry
    {
        // "event" - служебное слово C#, поэтому @
        public string @event, device, time;
    }

    public class Data
    {
        public List<Allowed> whitelist = new List<Allowed>();
        public List<LogEntry> logs = new List<LogEntry>();
        // Устройства, которые отключила сама программа
        public List<string> blocked = new List<string>();
    }

    // Хранилище: тот же usb_guardian.json, что и в версии на Python
    public class Store
    {
        private readonly string path;
        private readonly object sync = new object();

        public Store(string path) { this.path = path; }

        public Data Load()
        {
            lock (sync)
            {
                if (!File.Exists(path)) return new Data();

                // Повреждённый файл не считаем пустым
                Data data;
                try
                {
                    data = new JavaScriptSerializer().Deserialize<Data>(
                        File.ReadAllText(path, Encoding.UTF8));
                }
                catch (Exception e)
                {
                    throw new InvalidDataException(
                        "Не удалось прочитать usb_guardian.json: " + e.Message);
                }
                if (data == null)
                    throw new InvalidDataException("Файл usb_guardian.json пуст");
                if (data.whitelist == null) data.whitelist = new List<Allowed>();
                if (data.logs == null) data.logs = new List<LogEntry>();
                if (data.blocked == null) data.blocked = new List<string>();
                return data;
            }
        }

        private void Change(Action<Data> action)
        {
            lock (sync)
            {
                Data data = Load();
                action(data);
                string temp = path + ".tmp";
                File.WriteAllText(temp,
                    new JavaScriptSerializer().Serialize(data), new UTF8Encoding(false));
                if (File.Exists(path)) File.Replace(temp, path, null);
                else File.Move(temp, path);
            }
        }

        public void Add(UsbDevice d)
        {
            Change(data =>
            {
                data.whitelist.RemoveAll(a => a.instance_id == d.Id);
                data.whitelist.Add(new Allowed
                {
                    id = data.whitelist.Count == 0 ? 1 : data.whitelist.Max(a => a.id) + 1,
                    name = d.Name, vid = d.Vid, pid = d.Pid, serial = d.Serial,
                    instance_id = d.Id, created_at = Now()
                });
            });
        }

        public void Remove(int id)
        {
            Change(data => data.whitelist.RemoveAll(a => a.id == id));
        }

        public void Log(string text, string device)
        {
            Change(data =>
            {
                data.logs.Add(new LogEntry { @event = text, device = device, time = Now() });
                if (data.logs.Count > 500)
                    data.logs.RemoveRange(0, data.logs.Count - 500);
            });
        }

        public void SetBlocked(string id, bool blocked)
        {
            Change(data =>
            {
                data.blocked.Remove(id);
                if (blocked) data.blocked.Add(id);
            });
        }

        private static string Now()
        {
            return DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
        }

        public static bool IsAllowed(Data data, UsbDevice d)
        {
            return data.whitelist.Any(a =>
                // ID вида USBSTOR содержит серийный номер
                (a.instance_id == d.Id &&
                    (d.Id.StartsWith("USBSTOR\\") || string.IsNullOrEmpty(a.serial))) ||
                (!string.IsNullOrEmpty(a.serial) && a.serial == d.Serial &&
                    a.vid == d.Vid && a.pid == d.Pid));
        }
    }

    public class Guard
    {
        private readonly Store store;
        private readonly Func<string, bool, bool> setEnabled;
        private readonly HashSet<string> failed = new HashSet<string>();

        public volatile bool Enabled = true;
        // Один раз после выключения защиты: включить все отключённые USB-диски
        public volatile bool RestoreAll;

        public Guard(Store store, Func<string, bool, bool> setEnabled)
        {
            this.store = store;
            this.setEnabled = setEnabled;
        }

        // Возвращает true, если состояние устройств изменилось
        public bool Check(List<UsbDevice> devices)
        {
            bool changed = false;
            bool all = RestoreAll;
            RestoreAll = false;
            Data data = store.Load();

            foreach (UsbDevice d in devices)
            {
                bool disabled = d.Status == "Отключено";

                if (!Enabled)
                {
                    // Пока защита выключена, включаем и те флешки, что были
                    // заблокированы раньше и вставлены только сейчас
                    if (disabled && (all || data.blocked.Contains(d.Id)))
                        changed |= Enable(d);
                }
                else if (Store.IsAllowed(data, d))
                {
                    if (disabled) changed |= Enable(d);
                }
                else if (!d.System && d.Status == "OK")
                {
                    if (setEnabled(d.Id, false))
                    {
                        store.SetBlocked(d.Id, true);
                        store.Log("Заблокировано", d.Name);
                        failed.Remove(d.Id);
                        changed = true;
                    }
                    else if (failed.Add(d.Id))
                    {
                        store.Log("Не удалось заблокировать", d.Name);
                    }
                }
            }
            return changed;
        }

        private bool Enable(UsbDevice d)
        {
            if (!setEnabled(d.Id, true))
            {
                if (failed.Add(d.Id)) store.Log("Не удалось включить", d.Name);
                return false;
            }
            store.SetBlocked(d.Id, false);
            store.Log("Включено", d.Name);
            failed.Remove(d.Id);
            return true;
        }
    }

    // Работа с устройствами через Windows API
    public static class Windows
    {
        private const string DiskClass = "{4d36e967-e325-11ce-bfc1-08002be10318}";
        private const string DiskInterface = "{53f56307-b6bf-11d0-94f2-00a0c91efb8b}";

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_ID_List_Size(out int size, string filter, int flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_ID_List(string filter, char[] buffer, int size, int flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Locate_DevNode(out int node, string id, int flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_DevNode_Registry_Property(int node, int property,
            IntPtr type, StringBuilder buffer, ref int length, int flags);
        [DllImport("cfgmgr32.dll")]
        static extern int CM_Get_Parent(out int parent, int node, int flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_ID(int node, StringBuilder buffer, int length, int flags);
        [DllImport("cfgmgr32.dll")]
        static extern int CM_Get_DevNode_Status(out int status, out int problem, int node, int flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFile(string name, int access, int share,
            IntPtr security, int creation, int flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool DeviceIoControl(SafeFileHandle handle, int code, IntPtr input,
            int inputSize, int[] output, int outputSize, out int returned, IntPtr overlapped);

        public static bool IsAdmin()
        {
            return new WindowsPrincipal(WindowsIdentity.GetCurrent())
                .IsInRole(WindowsBuiltInRole.Administrator);
        }

        private static int? DiskNumber(string path)
        {
            using (SafeFileHandle handle = CreateFile(path, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                if (handle.IsInvalid) return null;
                int[] data = new int[3];
                int returned;
                bool ok = DeviceIoControl(handle, 0x2D1080, IntPtr.Zero, 0,
                    data, 12, out returned, IntPtr.Zero);
                return ok ? data[1] : (int?)null;
            }
        }

        public static List<UsbDevice> Scan()
        {
            // Диски с Windows и с самой программой отключать нельзя
            int? system = DiskNumber(@"\\.\" + Environment.GetEnvironmentVariable("SystemDrive"));
            if (system == null)
                throw new InvalidOperationException("Не удалось определить системный диск");
            string root = Path.GetPathRoot(AppDomain.CurrentDomain.BaseDirectory).TrimEnd('\\');
            int? own = root.Length == 2 ? DiskNumber(@"\\.\" + root) : null;

            const int flags = 0x200 | 0x100; // по классу, только подключённые
            int size;
            Check(CM_Get_Device_ID_List_Size(out size, DiskClass, flags));
            char[] buffer = new char[size];
            Check(CM_Get_Device_ID_List(DiskClass, buffer, size, flags));

            var result = new List<UsbDevice>();
            foreach (string id in new string(buffer).Split(
                new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries))
            {
                int node;
                if (CM_Locate_DevNode(out node, id, 0) != 0) continue;

                var parentId = new StringBuilder(512);
                int parent;
                if (CM_Get_Parent(out parent, node, 0) == 0)
                    CM_Get_Device_ID(parent, parentId, parentId.Capacity, 0);
                string up = parentId.ToString();

                bool usbstor = id.StartsWith("USBSTOR\\", StringComparison.OrdinalIgnoreCase);
                if (!usbstor && !up.StartsWith("USB\\", StringComparison.OrdinalIgnoreCase))
                    continue;

                var name = new StringBuilder(512);
                int length = name.Capacity * 2;
                CM_Get_DevNode_Registry_Property(node, 0x0D, IntPtr.Zero, name, ref length, 0);

                int state, problem;
                string status = "Error";
                if (CM_Get_DevNode_Status(out state, out problem, node, 0) == 0)
                {
                    if (problem == 22) status = "Отключено";
                    else if ((state & 0x8) != 0 && problem == 0) status = "OK";
                }

                string[] parts = (usbstor ? id : up).Split('\\');
                int? number = DiskNumber(@"\\?\" + id.Replace('\\', '#') + "#" + DiskInterface);

                result.Add(new UsbDevice
                {
                    Name = name.Length > 0 ? name.ToString() : "USB-накопитель",
                    Id = id,
                    Vid = Match(up, "VID_"),
                    Pid = Match(up, "PID_"),
                    Serial = parts.Length > 2 ? parts[2] : "",
                    Status = status,
                    System = number != null && (number == system || number == own)
                });
            }
            return result;
        }

        private static void Check(int code)
        {
            if (code != 0) throw new InvalidOperationException("Ошибка Windows " + code);
        }

        private static string Match(string text, string prefix)
        {
            return Regex.Match(text, prefix + "([0-9A-Fa-f]{4})").Groups[1].Value.ToUpper();
        }

        public static bool SetEnabled(string id, bool enabled)
        {
            var info = new ProcessStartInfo("pnputil.exe",
                (enabled ? "/enable-device" : "/disable-device") + " \"" + id + "\"")
            { UseShellExecute = false, CreateNoWindow = true };

            using (Process process = Process.Start(info))
            {
                if (!process.WaitForExit(30000)) { process.Kill(); return false; }
                return process.ExitCode == 0;
            }
        }
    }
}
