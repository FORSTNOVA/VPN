use anyhow::{Context, Result};
use std::{
    io::{self, Write},
    os::windows::process::CommandExt,
    path::PathBuf,
    process::Command,
    ptr,
};
use windows_sys::Win32::{
    Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*,
    System::Rpc::RPC_C_AUTHN_WINNT,
};

// A dynamic WFP session owns the filters, including on abnormal process exit.
pub struct DnsGuard {
    handle: HANDLE,
    nrpt_started: bool,
}
// WFP engine handles are process-wide. The owning Kernel serializes access.
unsafe impl Send for DnsGuard {}

const NRPT_REMOVE: &str = "Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'SmartVPN-TUN' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue";

fn nrpt_install_script() -> String {
    format!("{NRPT_REMOVE}\nAdd-DnsClientNrptRule -Namespace '.' -NameServers '198.18.0.2' -Comment 'SmartVPN-TUN' -ErrorAction Stop | Out-Null")
}

fn run_powershell(script: &str) -> Result<()> {
    let windows = std::env::var_os("SystemRoot").context("读取 Windows 系统目录")?;
    let output = Command::new(
        PathBuf::from(windows).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
    )
    .creation_flags(0x08000000) // CREATE_NO_WINDOW
    .args(["-NoProfile", "-NonInteractive", "-Command", script])
    .output()
    .context("启动 Windows PowerShell")?;
    anyhow::ensure!(
        output.status.success(),
        "PowerShell ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

fn status(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

impl DnsGuard {
    pub fn install(tun_index: u32) -> Result<Self> {
        use windows_sys::Win32::NetworkManagement::{
            IpHelper::ConvertInterfaceIndexToLuid, Ndis::NET_LUID_LH,
        };
        let mut luid = NET_LUID_LH::default();
        unsafe { status(ConvertInterfaceIndexToLuid(tun_index, &mut luid)) }
            .context("读取 SmartVPN 网卡标识")?;
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut handle = ptr::null_mut();
        unsafe {
            status(FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut handle,
            ))
        }
        .context("打开 Windows DNS 防泄漏过滤会话")?;
        let mut guard = Self {
            handle,
            nrpt_started: false,
        };
        unsafe { status(FwpmTransactionBegin0(handle, 0)) }?;
        let mut label: Vec<u16> = "SmartVPN DNS protection\0".encode_utf16().collect();
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            for port in [53u16, 853] {
                let mut conditions = [
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT16,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                        },
                    },
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                        matchType: FWP_MATCH_NOT_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT64,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                uint64: unsafe { &mut luid.Value },
                            },
                        },
                    },
                ];
                let filter = FWPM_FILTER0 {
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: label.as_mut_ptr(),
                        description: ptr::null_mut(),
                    },
                    layerKey: layer,
                    subLayerKey: FWPM_SUBLAYER_UNIVERSAL,
                    action: FWPM_ACTION0 {
                        r#type: FWP_ACTION_BLOCK,
                        ..Default::default()
                    },
                    numFilterConditions: conditions.len() as u32,
                    filterCondition: conditions.as_mut_ptr(),
                    ..Default::default()
                };
                unsafe {
                    status(FwpmFilterAdd0(
                        handle,
                        &filter,
                        ptr::null_mut(),
                        ptr::null_mut(),
                    ))
                }
                .with_context(|| format!("添加非 TUN 网卡的 DNS 端口 {port} 过滤器"))?;
            }
        }
        unsafe { status(FwpmTransactionCommit0(handle)) }
            .context("启用 Windows DNS 防泄漏过滤器")?;
        guard.nrpt_started = true;
        run_powershell(&nrpt_install_script()).context("安装 SmartVPN-TUN NRPT 规则")?;
        Ok(guard)
    }
}
impl Drop for DnsGuard {
    fn drop(&mut self) {
        // Closing a session aborts any open transaction and deletes dynamic filters.
        unsafe {
            FwpmEngineClose0(self.handle);
        }
        if self.nrpt_started {
            if let Err(err) = run_powershell(NRPT_REMOVE) {
                let _ = writeln!(io::stderr(), "清理 SmartVPN-TUN NRPT 规则失败: {err:#}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nrpt_install_replaces_only_tagged_rules_with_tun_dns() {
        let script = nrpt_install_script();
        let (cleanup, add) = script.split_once('\n').unwrap();
        assert_eq!(cleanup, NRPT_REMOVE);
        assert!(cleanup.starts_with("Get-DnsClientNrptRule "));
        assert!(cleanup.contains(
            "| Where-Object { $_.Comment -eq 'SmartVPN-TUN' } | Remove-DnsClientNrptRule -Force"
        ));
        assert_eq!(add, "Add-DnsClientNrptRule -Namespace '.' -NameServers '198.18.0.2' -Comment 'SmartVPN-TUN' -ErrorAction Stop | Out-Null");
    }
}
