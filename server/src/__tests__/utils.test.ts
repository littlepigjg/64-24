import { describe, it, expect } from 'vitest';
import path from 'path';
import { sanitizePath, sanitizeFilename, isPathWithinBase, ensureDir, getDirSize, formatSize, parseNpmPackageName } from '../utils';

describe('sanitizePath', () => {
  describe('基础功能', () => {
    it('正常路径应保持不变', () => {
      expect(sanitizePath('normal-path')).toBe('normal-path');
      expect(sanitizePath('package_name')).toBe('package_name');
      expect(sanitizePath('@scope/package')).toBe('@scope/package');
      expect(sanitizePath('version-1.0.0')).toBe('version-1.0.0');
    });

    it('空字符串和无效输入应返回默认值', () => {
      expect(sanitizePath('')).toBe('_');
      expect(sanitizePath(null as any)).toBe('_');
      expect(sanitizePath(undefined as any)).toBe('_');
      expect(sanitizePath(123 as any)).toBe('_');
    });
  });

  describe('特殊字符处理', () => {
    it('应替换特殊字符为下划线', () => {
      expect(sanitizePath('file:name')).toBe('file_name');
      expect(sanitizePath('file*name')).toBe('file_name');
      expect(sanitizePath('file?name')).toBe('file_name');
      expect(sanitizePath('file"name')).toBe('file_name');
      expect(sanitizePath('file<name')).toBe('file_name');
      expect(sanitizePath('file>name')).toBe('file_name');
      expect(sanitizePath('file|name')).toBe('file_name');
      expect(sanitizePath('file name')).toBe('file_name');
      expect(sanitizePath('file\tname')).toBe('file_name');
      expect(sanitizePath('file\nname')).toBe('file_name');
    });

    it('应处理非ASCII字符', () => {
      expect(sanitizePath('文件名称')).toBe('____');
      expect(sanitizePath('пакет')).toBe('_____');
      expect(sanitizePath('日本語')).toBe('___');
    });
  });

  describe('路径遍历攻击防护', () => {
    it('应拦截 ../ 路径遍历', () => {
      expect(sanitizePath('../../etc/passwd')).toBe('_/_/etc/passwd');
      expect(sanitizePath('../../../etc/passwd')).toBe('_/_/_/etc/passwd');
      expect(sanitizePath('foo/../bar')).toBe('foo/_/bar');
      expect(sanitizePath('foo/../../bar')).toBe('foo/_/_/bar');
    });

    it('应拦截 .. 序列', () => {
      expect(sanitizePath('..')).toBe('_');
      expect(sanitizePath('../..')).toBe('_/_');
      expect(sanitizePath('....')).toBe('__');
      expect(sanitizePath('......')).toBe('___');
    });

    it('应拦截绝对路径（开头的斜杠）', () => {
      expect(sanitizePath('/etc/passwd')).toBe('etc/passwd');
      expect(sanitizePath('//etc/passwd')).toBe('etc/passwd');
      expect(sanitizePath('///etc/passwd')).toBe('etc/passwd');
    });

    it('应拦截 Windows 绝对路径', () => {
      expect(sanitizePath('C:\\Windows\\System32')).toBe('_/Windows/System32');
      expect(sanitizePath('D:\\Data\\file.txt')).toBe('_/Data/file.txt');
      expect(sanitizePath('C:/Windows/System32')).toBe('_/Windows/System32');
    });

    it('应拦截 Windows UNC 路径', () => {
      expect(sanitizePath('\\\\server\\share')).toBe('server/share');
      expect(sanitizePath('\\\\192.168.1.1\\share')).toBe('192.168.1.1/share');
    });

    it('应拦截反斜杠路径遍历', () => {
      expect(sanitizePath('..\\..\\etc\\passwd')).toBe('_/_/etc/passwd');
      expect(sanitizePath('foo\\..\\bar')).toBe('foo/_/bar');
    });

    it('应去除末尾的路径分隔符', () => {
      expect(sanitizePath('foo/')).toBe('foo');
      expect(sanitizePath('foo/bar/')).toBe('foo/bar');
      expect(sanitizePath('foo\\')).toBe('foo');
    });

    it('应合并连续的路径分隔符', () => {
      expect(sanitizePath('foo//bar')).toBe('foo/bar');
      expect(sanitizePath('foo\\\\bar')).toBe('foo/bar');
      expect(sanitizePath('foo/\\/bar')).toBe('foo/bar');
    });
  });

  describe('混合攻击场景', () => {
    it('应拦截编码和混淆的路径遍历', () => {
      expect(sanitizePath('..%2f..%2fetc%2fpasswd')).toBe('__2f__2fetc_2fpasswd');
      expect(sanitizePath('....//....//etc/passwd')).toBe('__/__/etc/passwd');
      expect(sanitizePath('.\\./.\\./etc/passwd')).toBe('etc/passwd');
    });

    it('应拦截包含特殊字符的路径遍历', () => {
      expect(sanitizePath('/../../etc/passwd')).toBe('_/_/etc/passwd');
      expect(sanitizePath('C:\\..\\..\\etc\\passwd')).toBe('_/_/_/etc/passwd');
    });
  });
});

describe('sanitizeFilename', () => {
  describe('基础功能', () => {
    it('正常文件名应保持不变', () => {
      expect(sanitizeFilename('package.tgz')).toBe('package.tgz');
      expect(sanitizeFilename('my-package-1.0.0.tar.gz')).toBe('my-package-1.0.0.tar.gz');
      expect(sanitizeFilename('@scope-package.json')).toBe('@scope-package.json');
    });

    it('空字符串和无效输入应返回默认值', () => {
      expect(sanitizeFilename('')).toBe('_');
      expect(sanitizeFilename(null as any)).toBe('_');
      expect(sanitizeFilename(undefined as any)).toBe('_');
      expect(sanitizeFilename(123 as any)).toBe('_');
    });
  });

  describe('路径分隔符拦截', () => {
    it('应移除所有路径分隔符（文件名不应包含路径）', () => {
      expect(sanitizeFilename('foo/bar.txt')).toBe('foo_bar.txt');
      expect(sanitizeFilename('foo\\bar.txt')).toBe('foo_bar.txt');
      expect(sanitizeFilename('foo/bar/baz.txt')).toBe('foo_bar_baz.txt');
      expect(sanitizeFilename('foo\\bar\\baz.txt')).toBe('foo_bar_baz.txt');
    });

    it('应拦截绝对路径作为文件名', () => {
      expect(sanitizeFilename('/etc/passwd')).toBe('_etc_passwd');
      expect(sanitizeFilename('C:\\Windows\\System32\\cmd.exe')).toBe('__Windows_System32_cmd.exe');
    });
  });

  describe('Windows 非法字符处理', () => {
    it('应替换 Windows 文件系统非法字符', () => {
      expect(sanitizeFilename('file:name.txt')).toBe('file_name.txt');
      expect(sanitizeFilename('file*name.txt')).toBe('file_name.txt');
      expect(sanitizeFilename('file?name.txt')).toBe('file_name.txt');
      expect(sanitizeFilename('file"name.txt')).toBe('file_name.txt');
      expect(sanitizeFilename('file<name.txt')).toBe('file_name.txt');
      expect(sanitizeFilename('file>name.txt')).toBe('file_name.txt');
      expect(sanitizeFilename('file|name.txt')).toBe('file_name.txt');
    });
  });

  describe('路径遍历攻击防护', () => {
    it('应拦截文件名中的 .. 序列', () => {
      expect(sanitizeFilename('../../../etc/passwd')).toBe('______etc_passwd');
      expect(sanitizeFilename('..\\..\\..\\etc\\passwd')).toBe('______etc_passwd');
      expect(sanitizeFilename('....')).toBe('__');
      expect(sanitizeFilename('..')).toBe('_');
    });

    it('应拦截开头的点号（隐藏文件）', () => {
      expect(sanitizeFilename('.htaccess')).toBe('htaccess');
      expect(sanitizeFilename('..hidden')).toBe('_hidden');
      expect(sanitizeFilename('./filename')).toBe('_filename');
    });
  });

  describe('文件名长度限制', () => {
    it('应截断超过 255 字符的文件名', () => {
      const longName = 'a'.repeat(300);
      const result = sanitizeFilename(longName);
      expect(result.length).toBe(255);
    });

    it('超长文件名带扩展名应保留扩展名', () => {
      const longName = 'a'.repeat(300) + '.tar.gz';
      const result = sanitizeFilename(longName);
      expect(result.length).toBeLessThanOrEqual(255);
      expect(result.endsWith('.tar.gz')).toBe(true);
    });
  });
});

describe('isPathWithinBase', () => {
  const baseDir = path.resolve('/tmp/storage');

  it('应允许存储目录内的路径', () => {
    expect(isPathWithinBase(path.join(baseDir, 'file.txt'), baseDir)).toBe(true);
    expect(isPathWithinBase(path.join(baseDir, 'subdir', 'file.txt'), baseDir)).toBe(true);
    expect(isPathWithinBase(path.join(baseDir, 'a', 'b', 'c', 'file.txt'), baseDir)).toBe(true);
  });

  it('应允许基础目录本身', () => {
    expect(isPathWithinBase(baseDir, baseDir)).toBe(true);
  });

  it('应拒绝存储目录外的路径', () => {
    expect(isPathWithinBase('/tmp/other/file.txt', baseDir)).toBe(false);
    expect(isPathWithinBase('/etc/passwd', baseDir)).toBe(false);
    expect(isPathWithinBase(path.resolve(baseDir, '..', 'other'), baseDir)).toBe(false);
  });

  it('应拒绝路径遍历到目录外', () => {
    expect(isPathWithinBase(path.join(baseDir, '..', 'etc', 'passwd'), baseDir)).toBe(false);
    expect(isPathWithinBase(path.join(baseDir, 'subdir', '..', '..', 'etc'), baseDir)).toBe(false);
  });
});

describe('ensureDir', () => {
  it('应创建目录而不报错', () => {
    const testDir = path.join(process.cwd(), 'test-tmp-dir-' + Date.now());
    expect(() => ensureDir(testDir)).not.toThrow();
    const fs = require('fs');
    expect(fs.existsSync(testDir)).toBe(true);
    fs.rmdirSync(testDir);
  });
});

describe('getDirSize', () => {
  it('应返回 0 对于不存在的目录', () => {
    expect(getDirSize('/nonexistent/path/that/does/not/exist')).toBe(0);
  });
});

describe('formatSize', () => {
  it('应正确格式化文件大小', () => {
    expect(formatSize(0)).toBe('0 B');
    expect(formatSize(1023)).toBe('1023 B');
    expect(formatSize(1024)).toBe('1 KB');
    expect(formatSize(1024 * 1024)).toBe('1 MB');
    expect(formatSize(1024 * 1024 * 1024)).toBe('1 GB');
  });
});

describe('parseNpmPackageName', () => {
  it('应解析普通包名', () => {
    expect(parseNpmPackageName('lodash')).toEqual({ name: 'lodash' });
    expect(parseNpmPackageName('my-package')).toEqual({ name: 'my-package' });
  });

  it('应解析 scoped 包名', () => {
    expect(parseNpmPackageName('@types/node')).toEqual({ scope: '@types', name: 'node' });
    expect(parseNpmPackageName('@scope/my-package')).toEqual({ scope: '@scope', name: 'my-package' });
  });
});
