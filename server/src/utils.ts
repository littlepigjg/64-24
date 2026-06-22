import fs from 'fs';
import path from 'path';

export function ensureDir(dirPath: string): void {
  if (!fs.existsSync(dirPath)) {
    fs.mkdirSync(dirPath, { recursive: true });
  }
}

export function formatSize(bytes: number): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

export function getDirSize(dirPath: string): number {
  let totalSize = 0;
  if (!fs.existsSync(dirPath)) return 0;
  
  function walk(currentPath: string) {
    const stats = fs.statSync(currentPath);
    if (stats.isFile()) {
      totalSize += stats.size;
    } else if (stats.isDirectory()) {
      const files = fs.readdirSync(currentPath);
      for (const file of files) {
        walk(path.join(currentPath, file));
      }
    }
  }
  
  walk(dirPath);
  return totalSize;
}

export function formatDate(ts: number): string {
  return new Date(ts).toISOString().split('T')[0];
}

export function parseNpmPackageName(name: string): { scope?: string; name: string } {
  if (name.startsWith('@')) {
    const parts = name.split('/');
    return {
      scope: parts[0],
      name: parts.slice(1).join('/') || name,
    };
  }
  return { name };
}

export function sanitizePath(input: string): string {
  if (!input || typeof input !== 'string') return '_';
  let result = input;
  result = result.replace(/\\/g, '/');
  result = result.replace(/^[a-zA-Z]:/, '_');
  result = result.replace(/^\/+/, '');
  result = result.replace(/\.\./g, '_');
  let prev;
  do {
    prev = result;
    result = result.replace(/(^|\/)\.(\/|$)/g, '$1$2');
  } while (result !== prev);
  result = result.replace(/[^a-zA-Z0-9@._\-/]/g, '_');
  result = result.replace(/\/+/g, '/');
  result = result.replace(/^\/+/, '');
  result = result.replace(/\/+$/, '');
  if (result.length === 0) return '_';
  return result;
}

export function sanitizeFilename(input: string): string {
  if (!input || typeof input !== 'string') return '_';
  let result = input;
  result = result.replace(/\\/g, '/');
  result = result.replace(/^[a-zA-Z]:/, '_');
  result = result.replace(/\.\./g, '_');
  result = result.replace(/[\/:*?"<>|]/g, '_');
  result = result.replace(/[^a-zA-Z0-9@._\-]/g, '_');
  result = result.replace(/^[.\/]+/, '');
  result = result.replace(/[\/]+$/, '');
  if (result.length === 0) return '_';
  if (result.length > 255) {
    const firstDotIdx = result.indexOf('.');
    let ext = '';
    let nameWithoutExt = result;
    if (firstDotIdx > 0) {
      ext = result.substring(firstDotIdx);
      nameWithoutExt = result.substring(0, firstDotIdx);
    }
    const maxNameLen = 255 - ext.length;
    if (maxNameLen > 0 && nameWithoutExt.length > maxNameLen) {
      result = nameWithoutExt.substring(0, maxNameLen) + ext;
    } else if (maxNameLen <= 0) {
      result = result.substring(0, 255);
    }
  }
  return result;
}

export function isPathWithinBase(fullPath: string, basePath: string): boolean {
  const normalizedFull = path.resolve(fullPath);
  const normalizedBase = path.resolve(basePath);
  return normalizedFull.startsWith(normalizedBase + path.sep) || normalizedFull === normalizedBase;
}
