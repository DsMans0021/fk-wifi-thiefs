from setuptools import setup, find_packages
from pathlib import Path

# Read the README file
this_directory = Path(__file__).parent
long_description = (this_directory / "README.md").read_text(encoding='utf-8')

setup(
    name="fk-wifi-thiefs",
    version="2.0.0",
    author="DsMans0021",
    author_email="contact@dsmans0021.me",
    description="An advanced network security tool for Windows with ARP spoofing, live device tracking, and multi-target attack capabilities",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/dsmans0021/fk-wifi-thiefs",
    project_urls={
        "Bug Tracker": "https://github.com/dsmans0021/fk-wifi-thiefs/issues",
        "Documentation": "https://dsmans0021.me/",
        "Source Code": "https://github.com/dsmans0021/fk-wifi-thiefs",
        "Website": "https://dsmans0021.me/",
    },
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "Topic :: System :: Networking",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Operating System :: Microsoft :: Windows",
        "Environment :: Console",
    ],
    python_requires=">=3.7",
    install_requires=[
        "scapy>=2.4.5",
        "flask>=2.0.0",
        "psutil>=5.8.0",
        "requests>=2.25.0",
        "colorama>=0.4.4",
        "tabulate>=0.8.9",
        "mac-vendor-lookup>=0.1.0",
    ],
    entry_points={
        "console_scripts": [
            "fkwifithiefs=main:main_menu",
        ],
    },
    keywords="network security arp spoofing mitm wifi penetration-testing",
    include_package_data=True,
    zip_safe=False,
)
