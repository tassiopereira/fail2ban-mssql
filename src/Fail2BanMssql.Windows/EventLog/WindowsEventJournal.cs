using System.Diagnostics;
using System.Runtime.Versioning;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Diagnostics;

namespace Fail2BanMssql.Windows.EventLog;

/// <summary>
/// Grava no log próprio "fail2ban-mssql" do Visualizador de Eventos
/// (Logs de Aplicativos e Serviços), com IDs fixos e tamanho máximo configurado.
/// Criar o log exige administrador: o serviço (LocalSystem) e o install.ps1 fazem isso.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsEventJournal : IEventJournal, IDisposable
{
    private readonly System.Diagnostics.EventLog? _log;

    public WindowsEventJournal(EventLogOptions settings)
    {
        if (!settings.Enabled)
        {
            InitializationError = "desabilitado na configuração (Log.EventLog.Enabled = false)";
            return;
        }

        try
        {
            EnsureLog(settings);
            _log = new System.Diagnostics.EventLog(settings.LogName) { Source = settings.LogName };
        }
        catch (Exception ex)
        {
            InitializationError = $"não foi possível abrir o log '{settings.LogName}' ({ex.GetType().Name}: {ex.Message}). Rode como administrador ou execute o install.ps1.";
        }
    }

    /// <summary>Por que o Event Log não está disponível (null se está).</summary>
    public string? InitializationError { get; }

    public bool IsAvailable => _log is not null;

    /// <summary>Cria o log e a origem, se não existirem, e aplica tamanho máximo e sobrescrita.</summary>
    public static void EnsureLog(EventLogOptions settings)
    {
        if (!System.Diagnostics.EventLog.SourceExists(settings.LogName))
        {
            System.Diagnostics.EventLog.CreateEventSource(new EventSourceCreationData(settings.LogName, settings.LogName));
        }

        EnsureMessageFile(settings.LogName);

        using var log = new System.Diagnostics.EventLog(settings.LogName);
        var maxKb = Math.Clamp(settings.MaximumKilobytes, 64, 4_194_240);
        maxKb -= maxKb % 64; // o Windows exige múltiplo de 64 KB
        if (log.MaximumKilobytes != maxKb)
        {
            log.MaximumKilobytes = maxKb;
        }

        if (log.OverflowAction != OverflowAction.OverwriteAsNeeded)
        {
            log.ModifyOverflowPolicy(OverflowAction.OverwriteAsNeeded, 0);
        }
    }

    /// <summary>
    /// Num executável single-file, o .NET registra a origem apontando para uma DLL de mensagens que não existe
    /// em disco, e o Visualizador mostra "A descrição da ID de evento não foi encontrada".
    /// Aponta para a DLL de mensagens genérica do .NET Framework, presente em todo Windows suportado.
    /// </summary>
    private static void EnsureMessageFile(string logName)
    {
        var frameworkDll = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            @"Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll");
        if (!File.Exists(frameworkDll))
        {
            return;
        }

        using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
            $@"SYSTEM\CurrentControlSet\Services\EventLog\{logName}\{logName}", writable: true);
        if (key is not null && key.GetValue("EventMessageFile") as string is var current
            && (current is null || !File.Exists(Environment.ExpandEnvironmentVariables(current))))
        {
            key.SetValue("EventMessageFile", frameworkDll);
        }
    }

    public void Write(EventCode code, JournalLevel level, string message)
    {
        if (_log is null)
        {
            return;
        }

        var type = level switch
        {
            JournalLevel.Error => EventLogEntryType.Error,
            JournalLevel.Warning => EventLogEntryType.Warning,
            _ => EventLogEntryType.Information,
        };

        try
        {
            // Mensagens do Event Log têm limite de ~31 mil caracteres.
            _log.WriteEntry(message.Length > 30_000 ? message[..30_000] : message, type, (int)code);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // Nunca derrubar o serviço por falha ao gravar no Event Log.
        }
    }

    public void Dispose() => _log?.Dispose();
}
