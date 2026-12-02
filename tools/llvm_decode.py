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

    def instruction(self, data, address):
        if not 1 <= len(data) <= 15:
            raise ValueError('single-instruction window must contain 1..15 bytes')
        buffer = (ctypes.c_uint8 * len(data)).from_buffer_copy(data)
        text = ctypes.create_string_buffer(1024)
        length = self.library.LLVMDisasmInstruction(self.context, buffer, len(buffer),
                                                   address, text, len(text))
        if not 1 <= length <= len(data):
            raise ValueError('undecodable instruction; refusing byte resynchronization')
        return {'size': length, 'text': text.value.decode('ascii').strip()}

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
