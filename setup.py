from setuptools import setup, find_packages

setup(
    name="programlens",
    version="0.1.0",
    description="Autonomous Solana Program Analyzer",
    author="eonedgeproject",
    url="https://github.com/eonedgeproject-code/programlens",
    packages=find_packages(),
    python_requires=">=3.11",
    install_requires=[
        "solders>=0.21.0",
        "httpx>=0.27.0",
        "rich>=13.7.0",
        "base58>=2.1.0",
    ],
    entry_points={
        "console_scripts": [
            "programlens=programlens.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 3 - Alpha",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
        "Topic :: Software Development :: Testing",
    ],
)
