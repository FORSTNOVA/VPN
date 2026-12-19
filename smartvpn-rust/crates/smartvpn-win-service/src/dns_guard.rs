use anyhow::{Context, Result};
use std::{
    io::{self, Write},
    os::windows::process::CommandExt,
    path::PathBuf,
    process::Command,
    ptr,
};
use windows_sys::{
    core::{w, GUID},
    Win32::{
        Foundation::{LocalFree, HANDLE},
        NetworkManagement::WindowsFilteringPlatform::*,
        Security::PSECURITY_DESCRIPTOR,
        System::Rpc::{UuidCreate, RPC_C_AUTHN_WINNT, RPC_S_UUID_LOCAL_ONLY},
    },
};

// A dynamic WFP session owns the filters, including on abnormal process exit.
pub struct DnsGuard {
    handle: HANDLE,
    nrpt_started: bool,
}
// WFP engine handles are process-wide. The owning Kernel serializes access.
unsafe impl Send for DnsGuard {}

const NRPT_REMOVE: &str = "Get-DnsClientNrptRule -ErrorAction Stop | Where-Object { $_.Comment -eq 'SmartVPN-TUN' } | Remove-DnsClientNrptRule -Force -ErrorAction Stop";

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

// Both consumers of this module enable Win32_Security, but not its Authorization feature.
#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut PSECURITY_DESCRIPTOR,
        size: *mut u32,
    ) -> i32;
}

struct DnsServiceDescriptor(FWP_BYTE_BLOB);

impl DnsServiceDescriptor {
    fn new() -> Result<Self> {
        // Grant FWP_ACTRL_MATCH_FILTER to the NCSI and ICS services only.
        let sddl = w!("D:(A;;CC;;;S-1-5-80-3141615172-2057878085-1754447212-2405740020-3916490453)(A;;CC;;;S-1-5-80-3635958274-2059881490-2225992882-984577281-633327304)(A;;CC;;;S-1-5-80-2009329905-444645132-2728249442-922493431-93864177)(A;;CC;;;S-1-5-80-3935728946-315639613-922904133-3250794525-491832002)");
        let mut descriptor = ptr::null_mut();
        let mut size = 0;
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                1,
                &mut descriptor,
                &mut size,
            )
        } == 0
        {
            return Err(io::Error::last_os_error())
                .context("构建 NCSI 和 ICS 服务的 WFP 安全描述符");
        }
        Ok(Self(FWP_BYTE_BLOB {
            size,
            data: descriptor.cast(),
        }))
    }
}

impl Drop for DnsServiceDescriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0.data.cast()) };
    }
}

fn remote_port(port: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
        },
    }
}

impl DnsGuard {
    pub fn install_nrpt_only() -> Result<Self> {
        Self {
            handle: ptr::null_mut(),
            nrpt_started: false,
        }
        .install_nrpt()
    }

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
        let guard = Self {
            handle,
            nrpt_started: false,
        };
        unsafe { status(FwpmTransactionBegin0(handle, 0)) }?;
        let mut services = DnsServiceDescriptor::new()?;
        // Our permit may outrank our blocks, without shadowing another provider's filters.
        let mut sublayer_key = GUID::default();
        let uuid_status = unsafe { UuidCreate(&mut sublayer_key) };
        if uuid_status != RPC_S_UUID_LOCAL_ONLY {
            status(uuid_status as u32).context("生成 DNS 过滤子层标识")?;
        }
        let mut label: Vec<u16> = "SmartVPN DNS protection\0".encode_utf16().collect();
        let display = FWPM_DISPLAY_DATA0 {
            name: label.as_mut_ptr(),
            description: ptr::null_mut(),
        };
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: sublayer_key,
            displayData: display,
            // Classify DNS before lower-priority hard permits. Our own permit stays soft.
            weight: u16::MAX,
            ..Default::default()
        };
        unsafe { status(FwpmSubLayerAdd0(handle, &sublayer, ptr::null_mut())) }
            .context("添加 SmartVPN DNS 过滤子层")?;
        let non_tun = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
            matchType: FWP_MATCH_NOT_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint64: unsafe { &mut luid.Value },
                },
            },
        };
        let service_user = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_USER_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    sd: &mut services.0,
                },
            },
        };
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            let add = |action, weight, conditions: &mut [FWPM_FILTER_CONDITION0]| {
                let filter = FWPM_FILTER0 {
                    displayData: display,
                    layerKey: layer,
                    subLayerKey: sublayer_key,
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_VALUE0_0 { uint8: weight },
                    },
                    action: FWPM_ACTION0 {
                        r#type: action,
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
            };
            add(
                FWP_ACTION_PERMIT,
                10,
                &mut [remote_port(53), non_tun, service_user],
            )
            .context("添加 NCSI 和 ICS 服务的 DNS 端口 53 放行规则")?;
            for port in [53, 853] {
                add(FWP_ACTION_BLOCK, 5, &mut [remote_port(port), non_tun])
                    .with_context(|| format!("添加非 TUN 网卡的 DNS 端口 {port} 过滤器"))?;
            }
        }
        unsafe { status(FwpmTransactionCommit0(handle)) }
            .context("启用 Windows DNS 防泄漏过滤器")?;
        guard.install_nrpt()
    }

    fn install_nrpt(mut self) -> Result<Self> {
        self.nrpt_started = true;
        run_powershell(&nrpt_install_script()).context("安装 SmartVPN-TUN NRPT 规则")?;
        Ok(self)
    }
}
impl Drop for DnsGuard {
    fn drop(&mut self) {
        // Closing a session aborts any open transaction and deletes dynamic filters.
        if !self.handle.is_null() {
            if let Err(err) = status(unsafe { FwpmEngineClose0(self.handle) }) {
                let _ = writeln!(io::stderr(), "关闭 Windows DNS 防泄漏过滤会话失败: {err}");
            }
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
    fn descriptor_grants_only_ncsi_and_ics_services_the_wfp_match_right() {
        use windows_sys::Win32::Security::{
            EqualSid, GetAce, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
            GetSecurityDescriptorLength, IsValidSecurityDescriptor, LookupAccountNameW,
            ACCESS_ALLOWED_ACE, SE_SELF_RELATIVE, SE_SID,
        };

        let services = DnsServiceDescriptor::new().unwrap();
        let sd = services.0.data.cast();
        unsafe {
            assert_ne!(IsValidSecurityDescriptor(sd), 0);
            assert_eq!(GetSecurityDescriptorLength(sd), services.0.size);
            let mut control = 0;
            assert_ne!(GetSecurityDescriptorControl(sd, &mut control, &mut 0), 0);
            assert_ne!(control & SE_SELF_RELATIVE, 0);

            let mut present = 0;
            let mut dacl = ptr::null_mut();
            assert_ne!(
                GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut 0),
                0
            );
            assert_ne!(present, 0);
            assert!(!dacl.is_null());
            let accounts = [
                w!("NT SERVICE\\NlaSvc"),
                w!("NT SERVICE\\netprofm"),
                w!("NT SERVICE\\SharedAccess"),
                w!("NT SERVICE\\icssvc"),
            ];
            assert_eq!(usize::from((*dacl).AceCount), accounts.len());
            for (index, account) in accounts.into_iter().enumerate() {
                let mut ace = ptr::null_mut();
                assert_ne!(GetAce(dacl, index as u32, &mut ace), 0);
                let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
                assert_eq!((*ace).Header.AceType, 0); // ACCESS_ALLOWED_ACE_TYPE
                assert_eq!((*ace).Mask, FWP_ACTRL_MATCH_FILTER);

                let mut sid = SE_SID::default();
                let mut domain = [0u16; 256];
                let mut domain_len = domain.len() as u32;
                let mut sid_len = size_of::<SE_SID>() as u32;
                let expected = ptr::addr_of_mut!(sid).cast();
                assert_ne!(
                    LookupAccountNameW(
                        ptr::null(),
                        account,
                        expected,
                        &mut sid_len,
                        domain.as_mut_ptr(),
                        &mut domain_len,
                        &mut 0
                    ),
                    0,
                    "{}",
                    io::Error::last_os_error()
                );
                assert_ne!(
                    EqualSid(ptr::addr_of_mut!((*ace).SidStart).cast(), expected),
                    0
                );
            }
        }
    }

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
