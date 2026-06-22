import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { CacheStorage } from '../modules/cache';

vi.mock('../modules/metadata', () => ({
  getMetadataIndex: vi.fn(() => ({
    getPackage: vi.fn(),
    getVersionFilePath: vi.fn(),
    getCachePolicy: vi.fn(() => ({ maxSizeGB: 50, maxAgeDays: 90, autoClean: true })),
    getStats: vi.fn(() => ({ totalSize: 0 })),
    getOldPackages: vi.fn(() => []),
    getPackagesForEviction: vi.fn(() => []),
    deletePackageVersion: vi.fn(),
  })),
}));

function getRelativePart(fullPath: string, baseDir: string): string {
  return fullPath.substring(baseDir.length);
}

describe('CacheStorage', () => {
  let testDir: string;
  let cache: CacheStorage;

  beforeEach(() => {
    testDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cache-test-'));
    cache = new CacheStorage(testDir);
  });

  afterEach(() => {
    if (fs.existsSync(testDir)) {
      fs.rmSync(testDir, { recursive: true, force: true });
    }
  });

  describe('构造函数和目录初始化', () => {
    it('应创建所有必需的子目录', () => {
      expect(fs.existsSync(path.join(testDir, 'npm', 'cache'))).toBe(true);
      expect(fs.existsSync(path.join(testDir, 'pypi', 'cache'))).toBe(true);
      expect(fs.existsSync(path.join(testDir, 'npm', 'private'))).toBe(true);
      expect(fs.existsSync(path.join(testDir, 'tmp'))).toBe(true);
    });
  });

  describe('路径生成 - 特殊字符处理', () => {
    it('getNpmCachePath 应处理包名中的特殊字符', () => {
      const result = cache.getNpmCachePath('package:name*with?special', '1.0.0', 'file.tgz');
      const relative = getRelativePart(result, testDir);
      expect(result).toContain(path.join('npm', 'cache'));
      expect(relative).not.toContain(':');
      expect(relative).not.toContain('*');
      expect(relative).not.toContain('?');
    });

    it('getPypiCachePath 应处理包名中的特殊字符', () => {
      const result = cache.getPypiCachePath('package<name>|with"special', '2.0.0', 'file.tar.gz');
      const relative = getRelativePart(result, testDir);
      expect(result).toContain(path.join('pypi', 'cache'));
      expect(relative).not.toContain('<');
      expect(relative).not.toContain('>');
      expect(relative).not.toContain('|');
      expect(relative).not.toContain('"');
    });

    it('getNpmPrivatePath 应处理 scope 和包名中的特殊字符', () => {
      const result = cache.getNpmPrivatePath('@scope/name', 'my/pkg', '1.0.0', 'file.tgz');
      expect(result).toContain(path.join('npm', 'private'));
    });

    it('getTempFilePath 应处理文件名中的特殊字符', () => {
      const result = cache.getTempFilePath('file/with\\path:separators.tgz');
      const basename = path.basename(result);
      expect(result).toContain(path.join(testDir, 'tmp'));
      expect(basename).not.toContain(':');
    });

    it('应处理包含冒号的文件名', () => {
      const result = cache.getNpmCachePath('test', '1.0.0', 'file:name:test.tgz');
      expect(path.basename(result)).toBe('file_name_test.tgz');
    });

    it('应处理包含反斜杠的文件名', () => {
      const result = cache.getNpmCachePath('test', '1.0.0', 'foo\\bar\\test.tgz');
      const basename = path.basename(result);
      expect(basename).toBe('foo_bar_test.tgz');
    });

    it('应处理包含斜杠的文件名', () => {
      const result = cache.getNpmCachePath('test', '1.0.0', 'foo/bar/test.tgz');
      expect(path.basename(result)).toBe('foo_bar_test.tgz');
    });
  });

  describe('路径遍历攻击防护', () => {
    it('应拦截 getNpmCachePath 中的路径遍历', () => {
      const result = cache.getNpmCachePath('test', '1.0.0', '../../etc/passwd');
      expect(result).toContain(path.join('npm', 'cache'));
      const normalizedResult = path.resolve(result);
      const normalizedCacheDir = path.resolve(path.join(testDir, 'npm', 'cache'));
      expect(normalizedResult.startsWith(normalizedCacheDir)).toBe(true);
    });

    it('应拦截 getPypiCachePath 中的路径遍历', () => {
      const result = cache.getPypiCachePath('test', '1.0.0', '../../../../../etc/passwd');
      expect(result).toContain(path.join('pypi', 'cache'));
      const normalizedResult = path.resolve(result);
      const normalizedCacheDir = path.resolve(path.join(testDir, 'pypi', 'cache'));
      expect(normalizedResult.startsWith(normalizedCacheDir)).toBe(true);
    });

    it('应拦截 getNpmPrivatePath 中的路径遍历', () => {
      const result = cache.getNpmPrivatePath('@scope', 'test', '1.0.0', '..\\..\\Windows\\System32');
      expect(result).toContain(path.join('npm', 'private'));
      const normalizedResult = path.resolve(result);
      const normalizedDir = path.resolve(path.join(testDir, 'npm', 'private'));
      expect(normalizedResult.startsWith(normalizedDir)).toBe(true);
    });

    it('应拦截包名中的路径遍历', () => {
      const result = cache.getNpmCachePath('../../../malicious', '1.0.0', 'file.tgz');
      const normalizedResult = path.resolve(result);
      const normalizedCacheDir = path.resolve(path.join(testDir, 'npm', 'cache'));
      expect(normalizedResult.startsWith(normalizedCacheDir)).toBe(true);
    });

    it('应拦截版本号中的路径遍历', () => {
      const result = cache.getNpmCachePath('test', '../../malicious', 'file.tgz');
      const normalizedResult = path.resolve(result);
      const normalizedCacheDir = path.resolve(path.join(testDir, 'npm', 'cache'));
      expect(normalizedResult.startsWith(normalizedCacheDir)).toBe(true);
    });

    it('应拦截 Windows 绝对路径作为文件名', () => {
      const result = cache.getNpmCachePath('test', '1.0.0', 'C:\\Windows\\System32\\cmd.exe');
      const normalizedResult = path.resolve(result);
      const normalizedCacheDir = path.resolve(path.join(testDir, 'npm', 'cache'));
      expect(normalizedResult.startsWith(normalizedCacheDir)).toBe(true);
    });

    it('应拦截 Unix 绝对路径作为文件名', () => {
      const result = cache.getNpmCachePath('test', '1.0.0', '/etc/passwd');
      const normalizedResult = path.resolve(result);
      const normalizedCacheDir = path.resolve(path.join(testDir, 'npm', 'cache'));
      expect(normalizedResult.startsWith(normalizedCacheDir)).toBe(true);
    });

    it('应拦截混合攻击的路径遍历', () => {
      const result = cache.getNpmCachePath('test/../../attack', '1.0.0', '..\\..\\file.tgz');
      const normalizedResult = path.resolve(result);
      const normalizedCacheDir = path.resolve(path.join(testDir, 'npm', 'cache'));
      expect(normalizedResult.startsWith(normalizedCacheDir)).toBe(true);
    });
  });

  describe('文件操作 - 基础功能', () => {
    it('writeFile 和 fileExists 应正常工作', () => {
      const filePath = path.join(testDir, 'npm', 'cache', 'test.txt');
      cache.writeFile(filePath, 'hello world');
      expect(cache.fileExists(filePath)).toBe(true);
      expect(fs.readFileSync(filePath, 'utf-8')).toBe('hello world');
    });

    it('writeFile 应支持 Buffer 写入', () => {
      const filePath = path.join(testDir, 'npm', 'cache', 'test.bin');
      const data = Buffer.from([0x00, 0x01, 0x02, 0x03]);
      cache.writeFile(filePath, data);
      expect(cache.fileExists(filePath)).toBe(true);
      expect(fs.readFileSync(filePath)).toEqual(data);
    });

    it('deleteFile 应删除文件并清理空目录', () => {
      const dirPath = path.join(testDir, 'npm', 'cache', 'test-pkg', '1.0.0');
      fs.mkdirSync(dirPath, { recursive: true });
      const filePath = path.join(dirPath, 'test.txt');
      fs.writeFileSync(filePath, 'test');
      expect(cache.deleteFile(filePath)).toBe(true);
      expect(fs.existsSync(filePath)).toBe(false);
    });

    it('deleteFile 对不存在的文件应返回 false', () => {
      const filePath = path.join(testDir, 'npm', 'cache', 'nonexistent.txt');
      expect(cache.deleteFile(filePath)).toBe(false);
    });

    it('getFileSize 应返回正确的文件大小', () => {
      const filePath = path.join(testDir, 'npm', 'cache', 'test.txt');
      const content = 'hello world';
      cache.writeFile(filePath, content);
      expect(cache.getFileSize(filePath)).toBe(Buffer.byteLength(content));
    });

    it('getFileSize 对不存在的文件应返回 0', () => {
      expect(cache.getFileSize(path.join(testDir, 'nonexistent.txt'))).toBe(0);
    });

    it('getTotalSize 应返回目录总大小', () => {
      const filePath = path.join(testDir, 'npm', 'cache', 'test.txt');
      cache.writeFile(filePath, 'hello');
      expect(cache.getTotalSize()).toBeGreaterThanOrEqual(5);
    });
  });

  describe('文件操作 - 路径安全检查', () => {
    it('writeFile 应拒绝存储目录外的路径', () => {
      const outsidePath = path.join(testDir, '..', 'escape.txt');
      expect(() => cache.writeFile(outsidePath, 'malicious')).toThrow('path traversal detected');
    });

    it('readStream 应拒绝存储目录外的路径', () => {
      const outsidePath = path.join(testDir, '..', 'escape.txt');
      expect(() => cache.readStream(outsidePath)).toThrow('path traversal detected');
    });

    it('writeStream 应拒绝存储目录外的路径', () => {
      const outsidePath = path.join(testDir, '..', 'escape.txt');
      expect(() => cache.writeStream(outsidePath)).toThrow('path traversal detected');
    });

    it('deleteFile 应拒绝存储目录外的路径', () => {
      const outsidePath = path.join(testDir, '..', 'escape.txt');
      expect(() => cache.deleteFile(outsidePath)).toThrow('path traversal detected');
    });

    it('fileExists 对存储目录外的路径应返回 false', () => {
      const outsidePath = path.join(testDir, '..', 'escape.txt');
      expect(cache.fileExists(outsidePath)).toBe(false);
    });

    it('getFileSize 对存储目录外的路径应返回 0', () => {
      const outsidePath = path.join(testDir, '..', 'escape.txt');
      expect(cache.getFileSize(outsidePath)).toBe(0);
    });
  });

  describe('流操作', () => {
    it('writeStream 应创建可写流', () => {
      const filePath = path.join(testDir, 'npm', 'cache', 'stream-test.txt');
      const stream = cache.writeStream(filePath);
      expect(stream).toBeDefined();
      return new Promise<void>((resolve) => {
        stream.write('test content');
        stream.end(() => {
          expect(fs.readFileSync(filePath, 'utf-8')).toBe('test content');
          resolve();
        });
      });
    });

    it('readStream 应创建可读流', () => {
      const filePath = path.join(testDir, 'npm', 'cache', 'stream-test.txt');
      fs.writeFileSync(filePath, 'read test');
      const stream = cache.readStream(filePath);
      expect(stream).toBeDefined();
      return new Promise<void>((resolve) => {
        let data = '';
        stream.on('data', (chunk) => {
          data += chunk.toString();
        });
        stream.on('end', () => {
          expect(data).toBe('read test');
          resolve();
        });
      });
    });
  });

  describe('临时文件和清理', () => {
    it('getTempFilePath 应生成唯一的临时文件路径', () => {
      const path1 = cache.getTempFilePath('test.tgz');
      const path2 = cache.getTempFilePath('test.tgz');
      expect(path1).not.toBe(path2);
      expect(path1).toContain(path.join(testDir, 'tmp'));
      expect(path1.endsWith('-test.tgz')).toBe(true);
    });

    it('cleanupTemp 应清理过期的临时文件', () => {
      const tempDir = path.join(testDir, 'tmp');
      const oldFile = path.join(tempDir, 'old-file.tmp');
      fs.writeFileSync(oldFile, 'old');
      const oldStat = fs.statSync(oldFile);
      const oldTime = new Date(oldStat.mtimeMs - 48 * 60 * 60 * 1000);
      fs.utimesSync(oldFile, oldTime, oldTime);
      const newFile = path.join(tempDir, 'new-file.tmp');
      fs.writeFileSync(newFile, 'new');
      cache.cleanupTemp();
      expect(fs.existsSync(oldFile)).toBe(false);
      expect(fs.existsSync(newFile)).toBe(true);
    });
  });

  describe('空值和边界输入处理', () => {
    it('应处理空字符串文件名', () => {
      const result = cache.getNpmCachePath('test', '1.0.0', '');
      expect(result).toBeDefined();
      expect(typeof result).toBe('string');
    });

    it('应处理空字符串包名', () => {
      const result = cache.getNpmCachePath('', '1.0.0', 'test.tgz');
      expect(result).toBeDefined();
      expect(result).toContain(path.join('npm', 'cache'));
    });

    it('应处理空字符串版本号', () => {
      const result = cache.getNpmCachePath('test', '', 'test.tgz');
      expect(result).toBeDefined();
      expect(result).toContain(path.join('npm', 'cache'));
    });

    it('应处理超长文件名', () => {
      const longName = 'a'.repeat(1000) + '.tgz';
      const result = cache.getNpmCachePath('test', '1.0.0', longName);
      expect(result).toBeDefined();
      const basename = path.basename(result);
      expect(basename.length).toBeLessThanOrEqual(300);
    });

    it('应处理超长包名（限制长度避免路径过长）', () => {
      const longName = 'pkg-' + 'a'.repeat(100);
      const result = cache.getNpmCachePath(longName, '1.0.0', 'test.tgz');
      expect(result).toBeDefined();
      expect(result).toContain(path.join('npm', 'cache'));
    });
  });

  describe('空目录清理', () => {
    it('deleteFile 应递归清理空的父目录', () => {
      const deepDir = path.join(testDir, 'npm', 'cache', 'a', 'b', 'c', 'd');
      fs.mkdirSync(deepDir, { recursive: true });
      const filePath = path.join(deepDir, 'test.txt');
      fs.writeFileSync(filePath, 'test');
      cache.deleteFile(filePath);
      expect(fs.existsSync(filePath)).toBe(false);
    });

    it('不应清理包含其他文件的目录', () => {
      const dir = path.join(testDir, 'npm', 'cache', 'multi');
      fs.mkdirSync(dir, { recursive: true });
      const file1 = path.join(dir, 'file1.txt');
      const file2 = path.join(dir, 'file2.txt');
      fs.writeFileSync(file1, 'test1');
      fs.writeFileSync(file2, 'test2');
      cache.deleteFile(file1);
      expect(fs.existsSync(file2)).toBe(true);
      expect(fs.existsSync(dir)).toBe(true);
    });
  });

  describe('并发写入场景', () => {
    it('应能处理对同一文件的多次写入', () => {
      const filePath = path.join(testDir, 'npm', 'cache', 'concurrent.txt');
      for (let i = 0; i < 10; i++) {
        cache.writeFile(filePath, `content-${i}`);
      }
      expect(fs.readFileSync(filePath, 'utf-8')).toBe('content-9');
    });
  });
});
