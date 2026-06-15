# FkWiFiThiefs

<div align="center">

![FkWiFiThiefs](https://img.shields.io/badge/FkWiFiThiefs-Advanced_Network_Tool-blue)
![Python](https://img.shields.io/badge/Python-3.7+-green)
![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey)
![License](https://img.shields.io/badge/License-MIT-orange)
![Version](https://img.shields.io/badge/Version-2.0-brightgreen)

**An advanced network security tool for Windows with ARP spoofing, live device tracking, and multi-target attack capabilities.**

[![Developer](https://img.shields.io/badge/Developer-DsMans0021-blue)](https://dsmans0021.me/)
[![Website](https://img.shields.io/badge/Website-Visit_Online-orange)](https://dsmans0021.me/)

</div>

## 🚀 Features

### Core Functionality
- **🌐 Live Network Scanning** - Continuous background scanning with automatic device discovery
- **🎯 Multi-Target ARP Spoofing** - Attack multiple devices simultaneously with individual redirect URLs
- **📱 Device Tracking** - SQLite database with automatic device addition/removal (2-minute timeout)
- **🔍 MAC Vendor Lookup** - Automatic device manufacturer identification
- **🔄 Custom Redirect Support** - Choose preset redirects or custom URLs for each target
- **📊 Attack Logging** - Track all attack attempts in database
- **📤 Export Reports** - Export device data to CSV or JSON formats

### User Experience
- **🎨 Interactive Menu** - Clean, colored terminal interface with screen clearing
- **⚡ Fast Redirects** - Immediate traffic redirection without DNS spoofing delays
- **🛡️ Automatic Cleanup** - Restore system settings on exit or Ctrl+C
- **🔧 Network Interface Selection** - Choose from available network interfaces
- **💾 Persistent Database** - Device history and attack logs saved between sessions

## 📋 Requirements

- **Operating System**: Windows 10/11
- **Python**: 3.7 or higher
- **Privileges**: Administrator (required for network operations)
- **Network**: Active network connection with gateway access

## 🛠️ Installation

1. Clone the repository:
```bash
git clone https://github.com/dsmans0021/fk-wifi-thiefs.git
cd fk-wifi-thiefs
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Run as Administrator:
```bash
python main.py
```

## 📦 Dependencies

```
scapy>=2.4.5
flask>=2.0.0
psutil>=5.8.0
requests>=2.25.0
colorama>=0.4.4
tabulate>=0.8.9
mac-vendor-lookup>=0.1.0
```

## 🎯 Usage

### Quick Start

1. Run the tool as Administrator
2. Select your network interface
3. Start live scanning to discover devices
4. Select target(s) and choose redirect URLs
5. Launch ARP spoofing attack

### Menu Options

1. **Select Network Interface** - Choose which network interface to use
2. **Start Live Scanning** - Continuous background device discovery
3. **Start ARP Spoofing Attack** - Launch MITM attack on selected targets
4. **DNS Spoofing Configuration** - Enable/disable DNS spoofing (optional)
5. **View Attack History** - Check past attack records
6. **Export Report** - Export device data to CSV or JSON
7. **Settings & Credits** - View credits and visit developer website
8. **Exit** - Safely exit the application

### Attack Mode Features

- **Multi-Target Selection**: Select multiple devices by entering numbers separated by spaces, or type "all"
- **Rescan Option**: Type "rescan" to refresh device list if devices don't appear immediately
- **Individual Redirects**: Assign different redirect URLs to each target
- **Continuous Scanning**: Background scanning continues during target selection
- **Ctrl+C Support**: Press Ctrl+C to stop attack and return to menu with automatic cleanup

### Redirect Options

During attack mode, for each target you can choose:

1. **Middle Finger Gorilla** - Preset redirect URL
2. **Custom Redirect** - Enter your own custom URL

## ⚠️ Disclaimer

**This tool is for educational purposes only.** Use it only on networks you own or have explicit permission to test. Unauthorized use of this tool on networks you don't own may be illegal. The authors are not responsible for any misuse of this software.

## 🔒 Security Notes

- Always run as Administrator for full functionality
- The tool modifies system files (hosts file) and registry settings
- Automatic cleanup restores original settings on exit
- All attack attempts are logged in the database
- Device timeout prevents instant removal during temporary scan failures

## 📊 Database Structure

The tool uses SQLite (`fkwifithiefs.db`) with two tables:

### Devices Table
- `id` - Primary key
- `ip_address` - Device IP address (unique)
- `mac_address` - Device MAC address
- `hostname` - Device hostname
- `vendor` - Device manufacturer
- `first_seen` - First detection timestamp
- `last_seen` - Last detection timestamp
- `is_known` - Known device flag

### Attacks Table
- `id` - Primary key
- `target_ip` - Target IP address
- `target_mac` - Target MAC address
- `gateway_ip` - Gateway IP address
- `start_time` - Attack start timestamp
- `end_time` - Attack end timestamp
- `status` - Attack status

## 🛡️ Cleanup Process

The tool automatically cleans up on exit or Ctrl+C:
- Restores original hosts file
- Removes firewall rules
- Disables IP forwarding
- Closes database connections
- Stops background scanning threads

## 🎨 Keyboard Shortcuts

- **Ctrl+C** - Stop current operation and return to menu
- **0** - Exit current operation
- **rescan** - Refresh device list during target selection
- **all** - Select all discovered devices

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 👨‍💻 Developer

**FkWiFiThiefs** is developed and maintained by **DsMans0021**

- **Website**: [https://dsmans0021.me/](https://dsmans0021.me/)
- **Version**: 2.0

## 🙏 Acknowledgments

- [Scapy](https://scapy.net/) - Network packet manipulation
- [Flask](https://flask.palletsprojects.com/) - Web framework
- [Colorama](https://pypi.org/project/colorama/) - Terminal colors
- [Tabulate](https://pypi.org/project/tabulate/) - Table formatting
- [mac-vendor-lookup](https://pypi.org/project/mac-vendor-lookup/) - MAC address vendor lookup

## 📧 Contact

For questions or support, please visit [https://dsmans0021.me/](https://dsmans0021.me/) or open an issue on GitHub.

---

<div align="center">

**Made with ❤️ by DsMans0021**

**Advanced Network Security Tool**

</div>
