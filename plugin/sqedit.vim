if !has('vim9script') || v:version < 900
  finish
endif
vim9script
# sqedit.vim - edit OpenPGP encrypted files in place with Sequoia's sq,
# keeping their recipients. Port of gpgedit.vim from gpg to sq.
#
# Copyright (C) 2026 Patric Halama
# SPDX-License-Identifier: GPL-3.0-or-later
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License as published by the Free Software
# Foundation, either version 3 of the License, or (at your option) any later
# version. It is distributed WITHOUT ANY WARRANTY; see the LICENSE file.
#
# Plaintext only goes through pipes, never into temp, swap, undo or viminfo
# files.
#
# Both plugins handle the same files, so only one of them may be active. When
# gpgedit.vim is installed as well, sqedit stays off unless g:sqedit_enable is
# set; then it takes over from gpgedit, including :GpgList.

if exists('g:loaded_sqedit') || !has('unix') || !has('syntax')
  finish
endif
if !get(g:, 'sqedit_enable', false)
    && (exists('g:loaded_gpgedit') || !empty(globpath(&runtimepath, 'plugin/gpgedit.vim')))
  finish
endif
g:loaded_sqedit = 1
g:loaded_gpgedit = 1                    # do not load gpgedit.vim later on
g:loaded_gnupg = 1                      # do not load vim-gnupg as well
if exists('#GpgEdit')                   # gpgedit.vim was loaded before
  autocmd! GpgEdit
  augroup! GpgEdit
endif

const pattern: string = get(g:, 'sqedit_pattern', get(g:, 'gpgedit_pattern', '*.gpg,*.pgp'))

def Err(msg: string)
  echohl ErrorMsg | echomsg 'sq: ' .. msg | echohl None
enddef

# Output lines of an sq call that only returns metadata, independent of 'shell'
def Sq(args: string): list<string>
  const sh = &shell
  set shell=/bin/sh
  try
    return systemlist('LC_ALL=C sq --batch ' .. args .. ' 2>/dev/null')
  finally
    &shell = sh
  endtry
  return []
enddef

# The useful part of what sq writes to stderr: its error lines if there are
# any, otherwise everything but hints and progress
def Msg(err: list<string>): string
  const lines = mapnew(err, (_, l) => trim(l))->filter((_, l) => l != '')
  const errors = copy(lines)->filter((_, l) => l =~# '^\(Error\|because\):')
  return join(!empty(errors) ? errors : copy(lines)->filter((_, l) =>
    l !~# '^\(Hint:\|\$ \|Composing a message\|Decrypted by\|\d\+ authenticated signature\)'), ' | ')
enddef

# Checksum of the encrypted file, to notice changes made by someone else
def Checksum(file: string): string
  return filereadable(file) ? sha256(string(readblob(file))) : ''
enddef

# Run "ex" with pipes instead of temp files; returns [exit code, stderr lines].
# No --batch here: sq may have to ask for the password of a key.
def Run(ex: string, args: string): list<any>
  const errfile = tempname()
  const [st, sh, srr] = [&shelltemp, &shell, &shellredir]
  set noshelltemp shell=/bin/sh
  var rc = 1
  try
    execute 'silent ' .. ex .. ' !LC_ALL=C sq ' .. args .. ' 2>' .. shellescape(errfile, 1)
    rc = v:shell_error
  finally
    [&shelltemp, &shell, &shellredir] = [st, sh, srr]
  endtry
  const err = filereadable(errfile) ? readfile(errfile) : []
  delete(errfile)
  return [rc, err]
enddef

# Recipients of an encrypted file as certificate fingerprints, without
# decrypting it; [] and false if it cannot be written back the same way
def Recipients(file: string): list<any>
  var rcpt: list<string> = []
  var writable = true
  var expect = ''
  for line in Sq('inspect -- ' .. shellescape(file))
    const l = trim(line)
    if l =~# '^Passwords:' || l =~# '^Recipient: <'
      writable = false                  # password or hidden recipient
    elseif l =~# '^Recipient: \x\+$'
      add(rcpt, matchstr(l, '\x\+$'))   # replaced by the certificate if known
      expect = 'cert'
    elseif expect == 'cert' && l ==# 'Associated certificate:'
      expect = 'fpr'
    elseif expect == 'fpr' && l =~# '^\x\{16,}$'
      rcpt[-1] = l
      expect = ''
    else
      expect = ''
    endif
  endfor
  return [copy(rcpt)->filter((i, r) => index(rcpt, r) == i), writable]
enddef

def Open(file: string)
  setlocal noswapfile noundofile nomodeline
  setlocal viminfo= nobackup nowritebackup
  b:sq_file = resolve(file)
  b:sq_sum = Checksum(b:sq_file)
  b:sq_recipients = []
  b:sq_writable = true
  b:sq_armor = file =~? '\.asc$'
  if !filereadable(file)
    setlocal buftype=acwrite
    echo 'New file: enter recipients with :SqList, then :w'
    return
  endif
  [b:sq_recipients, b:sq_writable] = Recipients(file)
  b:sq_armor = get(readfile(file, '', 1), 0, '') =~ '^-----BEGIN PGP'
  const ul = &l:undolevels
  setlocal undolevels=-1
  # signatures that cannot be checked do not make sq decrypt fail
  var [rc, err] = Run(':0read ++edit', 'decrypt -- ' .. shellescape(file, 1))
  if rc != 0
    silent :%delete _
    setlocal nomodified nomodifiable readonly buftype=nofile
    b:sq_writable = false
    redraw!
    Err('decryption failed: ' .. Msg(err))
    return
  endif
  silent :$delete _
  &l:undolevels = ul
  setlocal buftype=acwrite nomodified
  if !b:sq_writable
    setlocal readonly
  endif
  execute 'silent doautocmd <nomodeline> BufReadPost ' .. fnameescape(fnamemodify(file, ':r'))
  setlocal nomodified
  cursor(1, 1)
  redraw!
enddef

def Save(file: string)
  if !get(b:, 'sq_writable', false)
    Err('not saved: buffer was not opened as a writable encrypted file') | return
  endif
  const rcpt: list<string> = get(b:, 'sq_recipients', [])
  if empty(rcpt)
    Err('not saved: no recipients, see :SqList') | return
  endif
  const real = resolve(file)
  if !v:cmdbang && Checksum(real) != (real == b:sq_file ? b:sq_sum : '')
    Err('not saved: ' .. (real == b:sq_file ? 'the file was changed by someone else since you opened it'
      : 'the target file exists') .. ' (use :w! to overwrite)')
    return
  endif
  # ciphertext, next to the target so that the rename is atomic
  const out = fnamemodify(real, ':h') .. '/.' .. fnamemodify(real, ':t') .. '.' .. getpid() .. '~'
  const opts = '--batch encrypt --without-signature '
    .. (b:sq_armor ? '' : '--binary ') .. '--output ' .. shellescape(out, 1) .. ' '
    .. join(mapnew(rcpt, (_, r) => '--for ' .. shellescape(r, 1)))
  const [rc, err] = Run(':%write', opts)
  if rc != 0 || getfsize(out) <= 0
    delete(out)
    redraw!
    Err('not saved: ' .. Msg(err))
    return
  endif
  const perm = getfperm(real)
  if rename(out, real) != 0
    delete(out)
    Err('not saved: cannot write ' .. real) | return
  endif
  if perm != '' | setfperm(real, perm) | endif
  if resolve(expand('%:p')) == real
    b:sq_file = real
    b:sq_sum = Checksum(real)
    setlocal nomodified
  endif
  redraw!
  echo 'encrypted to ' .. len(rcpt) .. ' recipient(s)'
enddef

# ---- recipients -----------------------------------------------------------

# Look up certificates with one sq call, all of them for an empty query;
# returns one dict per certificate
def Lookup(query: string): list<dict<any>>
  var keys: list<dict<any>> = []
  const args = 'cert list --gossip --unusable' .. (query == '' ? '' : ' -- ' .. shellescape(query))
  for l in Sq(args)
    if l =~# '^ - \x\+$'
      add(keys, {id: l[3 :], uid: '', state: ''})
    elseif empty(keys)
      continue
    elseif l =~# '^   - revoked'
      keys[-1].state = 'REVOKED'
    elseif l =~# '^   - \(expired\|not valid: .*expired\)'
      keys[-1].state = keys[-1].state == '' ? 'EXPIRED' : keys[-1].state
    elseif l =~# '^   - not \(valid\|live\)'
      keys[-1].state = keys[-1].state == '' ? 'UNUSABLE' : keys[-1].state
    elseif l =~# '^   - \[' && keys[-1].uid == ''
      keys[-1].uid = matchstr(l, '^   - \[[^]]*\] \zs.*')
    endif
  endfor
  return keys
enddef

# A recipient is a certificate fingerprint, or a key ID of an unknown certificate
def Line(id: string, keys: list<dict<any>>): string
  for k in keys
    if k.id ==? id || (len(id) == 16 && k.id[-16 :] ==? id)
      return id .. '  ' .. k.uid .. (k.state == '' ? '' : '  [' .. k.state .. ']')
    endif
  endfor
  return id .. '  [NOT IN CERT STORE]'
enddef

def Fill(rcpt: list<string>)
  const keys = Lookup('')
  const ul = &l:undolevels
  setlocal undolevels=-1
  silent :%delete _
  setline(1, ['# dd = remove, o + name/email/fingerprint = add, :w = apply, :q! = cancel']
    + mapnew(rcpt, (_, r) => Line(r, keys)))
  &l:undolevels = ul
  setlocal nomodified
enddef

# :SqList  open the recipients of this file as an editable buffer
def List()
  if !exists('b:sq_recipients')
    Err('not an encrypted file') | return
  endif
  const parent = bufnr()
  const rcpt: list<string> = b:sq_recipients
  const writable: bool = b:sq_writable
  const name = 'SQ-Recipients-' .. parent
  const win = bufwinid(get(b:, 'sq_list', -1))
  if win > 0
    win_gotoid(win)
    return
  endif
  execute 'silent botright :' .. min([len(rcpt) + 3, 20]) .. 'new'
  execute 'silent file ' .. name
  setlocal buftype=acwrite bufhidden=wipe noswapfile noundofile nobuflisted
  setlocal formatoptions-=r formatoptions-=o textwidth=0 nowrap
  b:sq_parent = parent
  setbufvar(parent, 'sq_list', bufnr())
  syntax match Comment /^#.*/
  syntax match WarningMsg /^?.*/
  syntax match ErrorMsg /\[[A-Z ]\+\]$/
  Fill(rcpt)
  cursor(min([2, line('$')]), 1)
  if !writable
    setlocal nomodifiable readonly
    return
  endif
  autocmd BufWriteCmd <buffer> Apply()
enddef

# :w in the list: all lines must resolve to exactly one usable certificate, or
# nothing changes
def Apply()
  const parent: number = b:sq_parent
  if !bufloaded(parent)
    Err('the file belonging to this list is no longer open') | return
  endif
  var result: list<string> = []
  var errors: list<string> = []
  var lines: list<string> = []
  for raw in getline(1, '$')
    const text = trim(raw)
    if text == '' || text[0] == '#'
      add(lines, raw)
      continue
    endif
    if text[0] == '?'
      add(lines, raw)
      add(errors, 'pick a key: delete the wrong lines and remove the "?" from the right one')
      continue
    endif
    const id = matchstr(text, '^\%(0x\)\?\zs\x\{16,64}\ze\%(\s\|$\)')
    const keys = Lookup(id != '' ? id : text)
    const good = copy(keys)->filter((_, k) => k.state == '')
    if len(good) == 1
      add(lines, raw)
      if index(result, good[0].id) < 0
        add(result, good[0].id)
      endif
    elseif len(good) > 1
      for k in good
        add(lines, '? ' .. k.id .. '  ' .. k.uid)
      endfor
      add(errors, '"' .. text .. '" is ambiguous')
    else
      add(lines, raw)
      add(errors, empty(keys) ? 'no certificate found for "' .. text .. '"'
        : keys[0].state .. ': ' .. keys[0].id .. ' ' .. keys[0].uid)
    endif
  endfor
  if empty(errors) && empty(result)
    add(errors, 'the list is empty')
  endif
  if empty(errors) && !v:cmdbang && !HaveSecret(result)
    add(errors, 'your own key is missing, you could not open the file again (use :w! to override)')
  endif
  if !empty(errors)
    if lines != getline(1, '$')
      silent :%delete _
      setline(1, lines)
    endif
    setlocal modified
    redraw
    Err('not applied: ' .. join(uniq(errors), ' | '))
    return
  endif
  setbufvar(parent, 'sq_recipients', result)
  setbufvar(parent, '&modified', 1)
  Fill(result)
  redraw
  echo len(result) .. ' recipient(s) applied, now save the file with :w'
enddef

# Secret keys can be in sq's own key store or in gpg-agent; sq only lists the
# latter when asked for a specific certificate
def HaveSecret(ids: list<string>): bool
  for id in ids
    if match(Sq('key list -- ' .. shellescape(id)), '^\s*- @.*: available') >= 0
      return true
    endif
  endfor
  return false
enddef

def Refuse()
  throw 'sqedit: only whole buffers can be written (a range would end up as plaintext)'
enddef

augroup SqEdit
  autocmd!
  execute 'autocmd BufReadCmd ' .. pattern .. ' Open(expand(''<afile>:p''))'
  execute 'autocmd BufWriteCmd ' .. pattern .. ' Save(expand(''<afile>:p''))'
  execute 'autocmd FileWriteCmd,FileAppendCmd ' .. pattern .. ' Refuse()'
augroup END

command! -bar SqList List()
command! -bar GpgList List()
