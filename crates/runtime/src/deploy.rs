use std::collections::HashMap;
use std::io::SeekFrom;
use std::path::PathBuf;

use bollard_stubs::models::ContainerConfig;
use crc::crc32;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt};
use tokio_byteorder::LittleEndian;
use uuid::Uuid;

use ya_client_model::activity::exe_script_command::VolumeMount;
use ya_runtime_sdk::runtime_api::deploy::ContainerVolume;

const MAX_CONFIG_JSON_BYTES: u32 = 1024 * 1024;

// GVMI predates multi-architecture images. Only a missing field means legacy x86.
#[derive(Default, Deserialize, Debug, PartialEq)]
enum ImageArch {
    #[default]
    #[serde(rename = "x86_64", alias = "amd64")]
    X86_64,
    #[serde(rename = "aarch64", alias = "arm64")]
    Aarch64,
}

#[derive(Deserialize)]
struct ImageMetadata {
    #[serde(default)]
    arch: ImageArch,
}

fn image_arch(json: &[u8]) -> serde_json::Result<&'static str> {
    Ok(match serde_json::from_slice::<ImageMetadata>(json)?.arch {
        ImageArch::X86_64 => "x86_64",
        ImageArch::Aarch64 => "aarch64",
    })
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DeploymentMount {
    pub name: String,
    pub guest_path: String,
    pub mount: VolumeMount,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Deployment {
    #[serde(default)]
    pub cpu_cores: usize,
    #[serde(default)]
    pub mem_mib: usize,
    #[serde(default)]
    pub task_packages: Vec<PathBuf>,
    pub user: (u32, u32),
    pub volumes: Vec<ContainerVolume>,
    pub mounts: Vec<DeploymentMount>,
    pub hostname: String,
    pub config: ContainerConfig,
}

impl Deployment {
    pub async fn try_from_input<Input>(
        mut input: Input,
        cpu_cores: usize,
        mem_mib: usize,
        task_packages: &[PathBuf],
        volume_override: HashMap<String, VolumeMount>,
        hostname: String,
    ) -> Result<Self, anyhow::Error>
    where
        Input: AsyncRead + AsyncSeek + Unpin,
    {
        let json_len: u32 = {
            let mut buf = [0; 8];
            input.seek(SeekFrom::End(-8)).await?;
            input.read_exact(&mut buf).await?;
            std::str::from_utf8(&buf)?.parse()?
        };
        anyhow::ensure!(
            json_len <= MAX_CONFIG_JSON_BYTES,
            "GVMI ContainerConfig size {json_len} exceeds the limit of {MAX_CONFIG_JSON_BYTES} bytes"
        );

        // The trailer contains the CRC32, the JSON and the eight-byte length field.
        let offset = 4 + i64::from(json_len) + 8;
        input.seek(SeekFrom::End(-offset)).await?;
        let crc = tokio_byteorder::AsyncReadBytesExt::read_u32::<LittleEndian>(&mut input).await?;
        let mut json = vec![0; json_len as usize];
        input.read_exact(&mut json).await?;
        anyhow::ensure!(
            crc32::checksum_ieee(&json) == crc,
            "Invalid ContainerConfig crc32 sum"
        );

        let arch = image_arch(&json)?;
        let expected = std::env::consts::ARCH;
        anyhow::ensure!(
            arch == expected,
            "GVMI architecture {arch} does not match guest {expected}"
        );
        let config: ContainerConfig = serde_json::from_str(std::str::from_utf8(&json)?)?;

        let mut volumes = parse_volumes(config.volumes.as_ref());

        // Host mount type is not permitted for rootfs
        for (path, mount) in &volume_override {
            if let VolumeMount::Host {} = mount {
                // catches `/` as well as `` and `///`  etc.
                if path.bytes().all(|b| b == b'/') {
                    return Err(anyhow::anyhow!(
                        r#"Volume of type `host` specified for path="/""#
                    ));
                }
            }
        }

        let mounts = volume_override
            .into_iter()
            .filter_map(|(path, vol_mount)| match vol_mount {
                VolumeMount::Host {} => {
                    let volume_present = volumes.iter().any(|vol| vol.path == path);
                    if !volume_present {
                        volumes.push(ContainerVolume {
                            name: format!("vol-{}", Uuid::new_v4()),
                            path,
                        });
                    }

                    None
                }

                VolumeMount::Ram { .. } => {
                    volumes.retain(|vol| vol.path != path);
                    Some(DeploymentMount {
                        name: format!("tmpfs-{}", Uuid::new_v4()),
                        guest_path: path,
                        mount: vol_mount,
                    })
                }

                VolumeMount::Storage { .. } => {
                    volumes.retain(|vol| vol.path != path);
                    Some(DeploymentMount {
                        name: format!("vol-{}.img", Uuid::new_v4()),
                        guest_path: path,
                        mount: vol_mount,
                    })
                }
            })
            .collect();

        Ok(Deployment {
            cpu_cores,
            mem_mib,
            task_packages: task_packages.into(),
            user: parse_user(config.user.as_ref()).unwrap_or((0, 0)),
            volumes,
            mounts,
            hostname,
            config,
        })
    }

    pub fn startup_config(&self) -> ya_vm_agent_protocol::StartupConfig {
        use ya_vm_agent_protocol::{StartupConfig, StartupVolume, StartupVolumeKind};
        StartupConfig {
            hostname: self.hostname.clone(),
            volumes: self
                .mounts
                .iter()
                .enumerate()
                .filter_map(|(index, mount)| {
                    let kind = match &mount.mount {
                        VolumeMount::Host {} => return None,
                        VolumeMount::Storage { errors, .. } => StartupVolumeKind::Storage {
                            serial: format!("vol-{index}"),
                            errors: errors.clone().unwrap_or_else(|| "continue".into()),
                        },
                        VolumeMount::Ram { size } => StartupVolumeKind::Ram {
                            size: size.as_u64(),
                        },
                    };
                    Some(StartupVolume {
                        path: mount.guest_path.clone(),
                        kind,
                    })
                })
                .collect(),
        }
    }

    pub fn env(&self) -> Vec<&str> {
        self.config
            .env
            .as_ref()
            .map(|v| v.iter().map(|s| s.as_str()).collect())
            .unwrap_or_default()
    }
}

fn parse_user(user: Option<&String>) -> anyhow::Result<(u32, u32)> {
    let user = user
        .map(|s| s.trim())
        .ok_or_else(|| anyhow::anyhow!("User field missing"))?;
    let mut split = user.splitn(2, ':');
    let uid: u32 = split
        .next()
        .ok_or_else(|| anyhow::anyhow!("Missing UID"))?
        .parse()?;
    let gid: u32 = split
        .next()
        .ok_or_else(|| anyhow::anyhow!("Missing GID"))?
        .parse()?;
    Ok((uid, gid))
}

fn parse_volumes(volumes: Option<&HashMap<String, HashMap<(), ()>>>) -> Vec<ContainerVolume> {
    let volumes = match volumes {
        Some(v) => v,
        _ => return Vec::new(),
    };
    volumes
        .keys()
        .map(|key| ContainerVolume {
            name: format!("vol-{}", Uuid::new_v4()),
            path: key.to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn startup_config_keeps_storage_serials_and_literal_paths() {
        use ya_vm_agent_protocol::StartupVolumeKind;
        let deployment = Deployment {
            hostname: "golem".into(),
            mounts: vec![
                DeploymentMount {
                    name: "ram".into(),
                    guest_path: "/".into(),
                    mount: VolumeMount::Ram {
                        size: "128MiB".parse().unwrap(),
                    },
                },
                DeploymentMount {
                    name: "disk".into(),
                    guest_path: "/output with spaces/\"quoted\"".into(),
                    mount: VolumeMount::Storage {
                        size: "16MiB".parse().unwrap(),
                        preallocate: None,
                        errors: None,
                    },
                },
            ],
            ..Default::default()
        };
        let config = deployment.startup_config();
        assert_eq!(config.hostname, "golem");
        assert_eq!(config.volumes[0].path, "/");
        assert_eq!(
            config.volumes[0].kind,
            StartupVolumeKind::Ram {
                size: 128 * 1024 * 1024
            }
        );
        assert_eq!(config.volumes[1].path, deployment.mounts[1].guest_path);
        assert_eq!(
            config.volumes[1].kind,
            StartupVolumeKind::Storage {
                serial: "vol-1".into(),
                errors: "continue".into(),
            }
        );
    }

    async fn deploy(input: &[u8]) -> anyhow::Result<Deployment> {
        Deployment::try_from_input(
            Cursor::new(input),
            1,
            512,
            &[],
            HashMap::new(),
            "test".into(),
        )
        .await
    }

    fn trailer(json: &[u8]) -> Vec<u8> {
        let mut bytes = crc32::checksum_ieee(json).to_le_bytes().to_vec();
        bytes.extend_from_slice(json);
        bytes.extend_from_slice(format!("{:08}", json.len()).as_bytes());
        bytes
    }

    #[tokio::test]
    async fn accepts_config_at_size_limit() {
        let mut json = serde_json::to_vec(&serde_json::json!({
            "arch": std::env::consts::ARCH, "Env": ["KEY=value"]
        }))
        .unwrap();
        json.resize(MAX_CONFIG_JSON_BYTES as usize, b' ');
        let deployment = deploy(&trailer(&json)).await.unwrap();
        assert_eq!(deployment.env(), ["KEY=value"]);
    }

    #[test]
    fn image_architecture_is_explicit_except_for_legacy_x86() {
        assert_eq!(image_arch(b"{}").unwrap(), "x86_64");
        assert_eq!(image_arch(br#"{"arch":"amd64"}"#).unwrap(), "x86_64");
        assert_eq!(image_arch(br#"{"arch":"arm64"}"#).unwrap(), "aarch64");
        assert!(image_arch(br#"{"arch":"mips"}"#).is_err());
        assert!(image_arch(br#"{"arch":null}"#).is_err());
        assert!(image_arch(br#"{"arch":"amd64","arch":"arm64"}"#).is_err());
    }

    #[tokio::test]
    async fn rejects_images_for_the_other_guest_architecture() {
        let other = if cfg!(target_arch = "aarch64") {
            "x86_64"
        } else {
            "aarch64"
        };
        let json = serde_json::to_vec(&serde_json::json!({"arch":other})).unwrap();
        let err = deploy(&trailer(&json)).await.unwrap_err();
        assert!(err.to_string().contains("does not match guest"));
        assert_eq!(
            deploy(&trailer(b"{}")).await.is_ok(),
            cfg!(target_arch = "x86_64")
        );
    }

    #[tokio::test]
    async fn rejects_oversized_config_before_seeking_to_crc() {
        // Only the length field is present. Seeking to the CRC would fail.
        let length = format!("{:08}", MAX_CONFIG_JSON_BYTES + 1);
        let err = deploy(length.as_bytes()).await.unwrap_err();
        assert!(err.to_string().contains("exceeds the limit"));
    }

    #[tokio::test]
    async fn rejects_oversized_footer_json_length() {
        let err = deploy(b"99999999").await.unwrap_err();
        assert!(err.to_string().contains("exceeds the limit"));
    }

    #[tokio::test]
    async fn rejects_invalid_config_crc() {
        let mut bytes = trailer(b"{}");
        bytes[0] ^= 1;
        let err = deploy(&bytes).await.unwrap_err();
        assert_eq!(err.to_string(), "Invalid ContainerConfig crc32 sum");
    }
}
