import { describe, expect, it } from 'vitest';
import {
  osvEcosystemOf,
  parseApkInstalled,
  parseDpkgStatus,
  parseOsRelease,
  wantedFile,
} from './packages.js';

const NL = String.fromCharCode(10);

describe('parseOsRelease and osvEcosystemOf', () => {
  it('names the OSV ecosystem of Debian, Ubuntu and Alpine releases', () => {
    const debian = parseOsRelease(
      ['PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"', 'ID=debian', 'VERSION_ID="12"'].join(NL)
    );
    expect(debian).toEqual({ id: 'debian', versionId: '12' });
    expect(osvEcosystemOf(debian)).toEqual({ ecosystem: 'Debian:12', family: 'dpkg' });
    expect(osvEcosystemOf(parseOsRelease('ID=alpine\nVERSION_ID=3.20.3\n'))).toEqual({
      ecosystem: 'Alpine:v3.20',
      family: 'apk',
    });
    expect(osvEcosystemOf(parseOsRelease('ID=alpine\nVERSION_ID=3.20.0_alpha20240329\n'))).toEqual({
      ecosystem: 'Alpine:v3.20',
      family: 'apk',
    });
    expect(
      osvEcosystemOf(parseOsRelease('ID=alpine\nVERSION_ID=3.20\u0000evil\n'))
    ).toBeUndefined();
    expect(osvEcosystemOf(parseOsRelease('ID=ubuntu\nVERSION_ID="22.04"\n'))).toEqual({
      ecosystem: 'Ubuntu:22.04:LTS',
      family: 'dpkg',
    });
    expect(osvEcosystemOf(parseOsRelease('ID=ubuntu\nVERSION_ID="23.10"\n'))).toEqual({
      ecosystem: 'Ubuntu:23.10',
      family: 'dpkg',
    });
  });

  it('names no ecosystem for a release with no version, or another system', () => {
    expect(
      osvEcosystemOf(parseOsRelease('ID=debian\nPRETTY_NAME="Debian trixie/sid"\n'))
    ).toBeUndefined();
    expect(osvEcosystemOf(parseOsRelease('ID=wolfi\nVERSION_ID=20230201\n'))).toBeUndefined();
    expect(osvEcosystemOf({ id: null, versionId: null })).toBeUndefined();
  });
});

describe('parseDpkgStatus', () => {
  it('keeps installed packages, by source package and source version', () => {
    const status = [
      'Package: libssl3',
      'Status: install ok installed',
      'Source: openssl',
      'Version: 3.0.15-1~deb12u1',
      '',
      'Package: libc6',
      'Status: install ok installed',
      'Source: glibc (2.36-9+deb12u7)',
      'Version: 2.36-9+deb12u7+b1',
      '',
      'Package: gone',
      'Status: deinstall ok config-files',
      'Version: 1.0-1',
      '',
      'Package: bash',
      'Status: install ok installed',
      'Version: 5.2.15-2+b7',
      'Description: GNU Bourne Again SHell',
      ' continued line',
    ].join(NL);
    expect(parseDpkgStatus(status, true)).toEqual([
      {
        name: 'libssl3',
        version: '3.0.15-1~deb12u1',
        source: 'openssl',
        sourceVersion: '3.0.15-1~deb12u1',
      },
      {
        name: 'libc6',
        version: '2.36-9+deb12u7+b1',
        source: 'glibc',
        sourceVersion: '2.36-9+deb12u7',
      },
      { name: 'bash', version: '5.2.15-2+b7', source: 'bash', sourceVersion: '5.2.15-2+b7' },
    ]);
  });

  it('reads a distroless status.d file, which carries no Status field', () => {
    expect(parseDpkgStatus('Package: tzdata\nVersion: 2024a-0+deb12u1\n', false)).toEqual([
      {
        name: 'tzdata',
        version: '2024a-0+deb12u1',
        source: 'tzdata',
        sourceVersion: '2024a-0+deb12u1',
      },
    ]);
  });
});

describe('parseApkInstalled', () => {
  it('keeps each package by its origin', () => {
    const db = [
      'C:Q1abc=',
      'P:libcrypto3',
      'V:3.3.2-r0',
      'o:openssl',
      '',
      'P:musl',
      'V:1.2.5-r0',
      '',
    ].join(NL);
    expect(parseApkInstalled(db)).toEqual([
      { name: 'libcrypto3', version: '3.3.2-r0', source: 'openssl', sourceVersion: '3.3.2-r0' },
      { name: 'musl', version: '1.2.5-r0', source: 'musl', sourceVersion: '1.2.5-r0' },
    ]);
  });
});

describe('wantedFile', () => {
  it('keeps the release and package files and nothing else', () => {
    expect(wantedFile('etc/os-release')).toBeGreaterThan(0);
    expect(wantedFile('usr/lib/os-release')).toBeGreaterThan(0);
    expect(wantedFile('var/lib/dpkg/status')).toBeGreaterThan(0);
    expect(wantedFile('var/lib/dpkg/status.d/tzdata')).toBeGreaterThan(0);
    expect(wantedFile('var/lib/dpkg/status.d/tzdata.md5sums')).toBe(0);
    expect(wantedFile('lib/apk/db/installed')).toBeGreaterThan(0);
    expect(wantedFile('etc/passwd')).toBe(0);
    expect(wantedFile('var/lib/dpkg/status-old')).toBe(0);
  });
});
