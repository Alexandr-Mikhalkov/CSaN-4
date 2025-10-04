using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Laba4
{
    public static class TracertUtility
    {
        private static ushort sequenceNumber = 0;
        private static ushort pid = (ushort)Environment.ProcessId;
        private static Stopwatch sw = new Stopwatch();

        public static void Main(string[] args)
        {
            ParseArguments(args);

            if (args.Length == 0)
            {
                DisplayUsageHelp();
                return;
            } else
            {
                Data.targetHost = args[^1];
            }

            try
            {
                IPHostEntry targetInfo = Dns.GetHostEntry(Data.targetHost);
                IPAddress targetAddress = targetInfo.AddressList.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);

                if (targetAddress == null)
                {
                    Console.WriteLine("Не найден IPv4-адрес для указанного узла");
                    return;
                }

                Tracert(targetInfo.HostName, targetAddress);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Ошибка: {ex.Message}");
            }
        }

        private static void Tracert(string hostName, IPAddress targetIp)
        {
            using var icmpSocket = new Socket(targetIp.AddressFamily, SocketType.Raw, ProtocolType.Icmp);

            IPEndPoint targetEndPoint = new IPEndPoint(targetIp, 0);
            IPEndPoint localEndPoint = new IPEndPoint(IPAddress.Any, 0);
            icmpSocket.Bind(localEndPoint);
            icmpSocket.ReceiveTimeout = Data.timeout;

            Console.WriteLine($"Трассировка маршрута к {hostName} [{targetIp}]\n" +
                             $"с максимальным числом прыжков {Data.maxHops}:\n");

            for (int ttl = 1; ttl <= Data.maxHops; ttl++)
            {
                byte[] message = CreatePacket();
                icmpSocket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.IpTimeToLive, ttl);
             
                try
                {
                    EndPoint curEndPoint = new IPEndPoint(IPAddress.Any, 0);
                    byte[] response = new byte[256];
                    short[] time = new short[Data.requestCount];
                    for (int i = 0; i < Data.requestCount; i++)
                    {
                        sw.Start();
                        icmpSocket.SendTo(message, targetEndPoint);
                        icmpSocket.ReceiveFrom(response, ref curEndPoint);
                        sw.Stop();
                        time[i] = (short)sw.ElapsedMilliseconds;
                        sw.Reset();
                    }

                    byte responseType = response[20];
                    IPAddress receiverIp = ((IPEndPoint)curEndPoint).Address;
                    FormMessage(ttl, time, FormIpHostInfo(receiverIp));
                    if (responseType == 0)
                        break;
                }
                catch (SocketException e) when (e.SocketErrorCode == SocketError.TimedOut)
                {
                    sw.Stop();
                    sw.Reset();
                    Console.WriteLine($"{ttl,4}\t*\t*\t*   Превышен интервал ожидания для запроса.");
                }
                catch (Exception e)
                {
                    Console.WriteLine(e.Message);
                }
            }

            Console.WriteLine("\nТрассировка завершена.");
        }

        private static byte[] CreatePacket()
        {
            byte[] packet = new byte[8];
            ++sequenceNumber;
            packet[0] = 8; 
            packet[1] = 0; 
            packet[2] = 0; 
            packet[3] = 0; 
            packet[4] = (byte)(pid >> 8); 
            packet[5] = (byte)pid; 
            packet[6] = (byte)(sequenceNumber >> 8); 
            packet[7] = (byte)sequenceNumber; 
            ushort checksum = CalculateSum(packet);
            packet[2] = (byte)(checksum >> 8);
            packet[3] = (byte)checksum;

            return packet;
        }

        private static ushort CalculateSum(byte[] data)
        {
            int sum = 0;
            for (int i = 0; i < data.Length; i += 2)
            {
                sum += (ushort)((data[i] << 8) + data[i + 1]);
            }
            while (sum >> 16 != 0)
            {
                sum += sum & 0xffff + sum >> 16;
            }
            return (ushort)(~sum);
        }

        private static string FormIpHostInfo(IPAddress address)
        {
            if (Data.isResolveDns)
            {
                try
                {
                    var info = Dns.GetHostEntry(address);
                    return $" {info.HostName} [{address}]";
                }
                catch
                {
                    return $" {address}";
                }
            }
            return $" {address}";
        }

        private static void FormMessage(int iteration, short[] time, string ipHostInfo)
        {
            StringBuilder stringBuilder = new StringBuilder();
            stringBuilder.Append($"{iteration,4}");

            foreach (var t in time)
            {
                if (t < 1)
                    stringBuilder.Append($"{"<1",4} ms");
                else
                    stringBuilder.Append($"{t,4} ms");
            }

            stringBuilder.Append($"  {ipHostInfo}");
            Console.WriteLine(stringBuilder.ToString());
        }

        private static void ParseArguments(string[] args)
        {
            for (int i = 0; i < args.Length - 1; i++)
            {
                switch (args[i])
                {
                    case "-d":
                        Data.isResolveDns = false;
                        break;
                    case "-h":
                        Data.maxHops = int.Parse(args[++i]);
                        break;
                    case "-w":
                        Data.timeout = int.Parse(args[++i]);
                        break;
                    case "-n":
                        Data.requestCount = int.Parse(args[++i]);
                        break;
                }
            }
        }

        private static void DisplayUsageHelp()
        {
            Console.WriteLine(
                "Использование: TracertX [-d] [-h предельные_прыжки] [-w таймаут]\n" +
                "                     [-n запросы] целевой_хост\n\n" +
                "Параметры:\n" +
                "  -d        Не разрешать DNS-имена\n" +
                "  -h <число> Максимальное количество прыжков\n" +
                "  -w <мс>   Таймаут ожидания ответа\n" +
                "  -n <число> Количество попыток на прыжок\n");
        }
    }
}