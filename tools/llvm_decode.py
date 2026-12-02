"""Small adapter to the installed LLVM18 C disassembler, with fail-closed decoding."""
import ctypes


class Decoder:
    def __init__(self):
        self.library = ctypes.CDLL('/usr/lib/llvm-18/lib/libLLVM.so')
        library = self.library
        for name in ('LLVMInitializeX86TargetInfo', 'LLVMInitializeX86Target',
                     'LLVMInitializeX86TargetMC', 'LLVMInitializeX86Disassembler',
                     'LLVMInitializeX86AsmPrinter'):
            initialize = getattr(library, name)
            initialize.argtypes = []
            initialize.restype = None
            initialize()
        library.LLVMCreateDisasm.argtypes = [ctypes.c_char_p, ctypes.c_void_p,
                                           ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
        library.LLVMCreateDisasm.restype = ctypes.c_void_p
        library.LLVMSetDisasmOptions.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
        library.LLVMSetDisasmOptions.restype = ctypes.c_int
        library.LLVMDisasmInstruction.argtypes = [ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint64, ctypes.c_uint64,
            ctypes.c_char_p, ctypes.c_size_t]
        library.LLVMDisasmInstruction.restype = ctypes.c_size_t
        library.LLVMDisasmDispose.argtypes = [ctypes.c_void_p]
        library.LLVMDisasmDispose.restype = None
        self.context = library.LLVMCreateDisasm(b'x86_64-pc-windows', None, 0, None, None)
        if not self.context or not library.LLVMSetDisasmOptions(self.context, 2 | 4):
            raise RuntimeError('LLVM disassembler initialization failed')

    def _instruction(self, data, address):
        buffer = (ctypes.c_uint8 * len(data)).from_buffer_copy(data)
        text = ctypes.create_string_buffer(1024)
        length = self.library.LLVMDisasmInstruction(self.context, buffer, len(buffer),
                                                   address, text, len(text))
        if not 1 <= length <= len(data):
            raise ValueError('undecodable instruction; refusing byte resynchronization')
        return {'size': length, 'text': text.value.decode('ascii').strip()}

    def instruction(self, data, address):
        if not 1 <= len(data) <= 15:
            raise ValueError('single-instruction window must contain 1..15 bytes')
        result = self._instruction(data, address)
        # LLVM18 prints LOCK as a separate one-byte item. It is a prefix,
        # not an instruction boundary; admit only a complete lockable memory op.
        if result == {'size': 1, 'text': 'lock'} and data[0] == 0xf0:
            if len(data) == 1:
                raise ValueError('truncated lock prefix')
            operation = self._instruction(data[1:], address + 1)
            parts = operation['text'].split(None, 1)
            lockable = {'add', 'adc', 'and', 'btc', 'btr', 'bts', 'cmpxchg',
                        'cmpxchg8b', 'cmpxchg16b', 'dec', 'inc', 'neg', 'not',
                        'or', 'sbb', 'sub', 'xadd', 'xchg', 'xor'}
            operands = parts[1] if len(parts) == 2 else ''
            memory = operands if parts[0] == 'xchg' else operands.split(',', 1)[0]
            if parts[0] not in lockable or '[' not in memory:
                raise ValueError('lock prefix is not followed by a reviewed memory operation')
            return {'size': operation['size'] + 1, 'text': 'lock ' + operation['text']}
        return result

    def decode(self, data, address):
        if not 1 <= len(data) <= 4096:
            raise ValueError('decode input exceeds bounded function window')
        cursor = 0
        result = []
        while cursor < len(data):
            instruction = self.instruction(data[cursor:cursor + 15], address + cursor)
            result.append({'offset': cursor, **instruction})
            cursor += instruction['size']
        return result

    def close(self):
        if self.context:
            self.library.LLVMDisasmDispose(self.context)
            self.context = None
