import Darwin
import EndpointSecurity
import EndpointSecurityEvents
import EndpointSecurityTestSupport
import System
import Testing

// Every field gets a value of its own, so that reading the wrong one shows.
@Suite("FileEvents read each field from the matching C field")
struct FileEventFieldTests {
    @Test
    func open() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OPEN)
        message.configure {
            $0.event.open.fflag = FREAD | FWRITE | O_TRUNC
            $0.event.open.file = message.file(path: "/file/2")
        }
        let event = try #require(OpenEvent(message.message))
        #expect(event.flags == [.read, .write, .truncate])
        #expect(event.file.path == "/file/2")
    }

    @Test(arguments: [true, false])
    func close(isModified: Bool) throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_CLOSE)
        message.configure {
            $0.event.close.modified = isModified
            $0.event.close.target = message.file(path: "/target/2")
            $0.event.close.was_mapped_writable = !isModified
        }
        let event = try #require(CloseEvent(message.message))
        #expect(event.isModified == isModified)
        #expect(event.target.path == "/target/2")
        #expect(event.wasMappedWritable == !isModified)
    }

    @Test
    func closeInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_CLOSE, version: 5)
        let event = try #require(CloseEvent(message.message))
        #expect(event.wasMappedWritable == nil)
    }

    @Test
    func create() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_CREATE)
        message.configure {
            $0.event.create.destination_type = ES_DESTINATION_TYPE_NEW_PATH
            $0.event.create.destination.new_path.dir = message.file(path: "/directory")
            $0.event.create.destination.new_path.filename = message.string("name")
        }
        let event = try #require(CreateEvent(message.message))
        #expect(event.destination.path == "/directory/name")
    }

    @Test
    func write() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_WRITE)
        message.configure {
            $0.event.write.target = message.file(path: "/target/1")
        }
        let event = try #require(WriteEvent(message.message))
        #expect(event.target.path == "/target/1")
    }

    @Test
    func truncate() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_TRUNCATE)
        message.configure {
            $0.event.truncate.target = message.file(path: "/target/1")
        }
        let event = try #require(TruncateEvent(message.message))
        #expect(event.target.path == "/target/1")
    }

    @Test
    func rename() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_RENAME)
        message.configure {
            $0.event.rename.source = message.file(path: "/source/1")
            $0.event.rename.destination_type = ES_DESTINATION_TYPE_NEW_PATH
            $0.event.rename.destination.new_path.dir = message.file(path: "/directory")
            $0.event.rename.destination.new_path.filename = message.string("name")
        }
        let event = try #require(RenameEvent(message.message))
        #expect(event.source.path == "/source/1")
        #expect(event.destination.path == "/directory/name")
    }

    @Test
    func unlink() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_UNLINK)
        message.configure {
            $0.event.unlink.target = message.file(path: "/target/1")
            $0.event.unlink.parent_dir = message.file(path: "/parentDirectory/2")
        }
        let event = try #require(UnlinkEvent(message.message))
        #expect(event.target.path == "/target/1")
        #expect(event.parentDirectory.path == "/parentDirectory/2")
    }

    @Test
    func link() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_LINK)
        message.configure {
            $0.event.link.source = message.file(path: "/source/1")
            $0.event.link.target_dir = message.file(path: "/targetDirectory/2")
            $0.event.link.target_filename = message.string("/targetName/3")
        }
        let event = try #require(LinkEvent(message.message))
        #expect(event.source.path == "/source/1")
        #expect(event.targetDirectory.path == "/targetDirectory/2")
        #expect(event.targetName == "/targetName/3")
    }

    @Test
    func clone() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_CLONE)
        message.configure {
            $0.event.clone.source = message.file(path: "/source/1")
            $0.event.clone.target_dir = message.file(path: "/targetDirectory/2")
            $0.event.clone.target_name = message.string("/targetName/3")
        }
        let event = try #require(CloneEvent(message.message))
        #expect(event.source.path == "/source/1")
        #expect(event.targetDirectory.path == "/targetDirectory/2")
        #expect(event.targetName == "/targetName/3")
    }

    @Test
    func copyfile() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_COPYFILE)
        message.configure {
            $0.event.copyfile.source = message.file(path: "/source/1")
            $0.event.copyfile.target_file = message.file(path: "/existingTarget/2")
            $0.event.copyfile.target_dir = message.file(path: "/targetDirectory/3")
            $0.event.copyfile.target_name = message.string("/targetName/4")
            $0.event.copyfile.mode = 35
            $0.event.copyfile.flags = 42
        }
        let event = try #require(CopyfileEvent(message.message))
        #expect(event.source.path == "/source/1")
        #expect(event.existingTarget?.path == "/existingTarget/2")
        #expect(event.targetDirectory.path == "/targetDirectory/3")
        #expect(event.targetName == "/targetName/4")
        #expect(event.mode == 35)
        #expect(event.flags == 42)
    }

    @Test
    func exchangedata() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA)
        message.configure {
            $0.event.exchangedata.file1 = message.file(path: "/firstFile/1")
            $0.event.exchangedata.file2 = message.file(path: "/secondFile/2")
        }
        let event = try #require(ExchangedataEvent(message.message))
        #expect(event.firstFile.path == "/firstFile/1")
        #expect(event.secondFile.path == "/secondFile/2")
    }

    @Test
    func lookup() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_LOOKUP)
        message.configure {
            $0.event.lookup.source_dir = message.file(path: "/sourceDirectory/1")
            $0.event.lookup.relative_target = message.string("link//./name/")
        }
        let event = try #require(LookupEvent(message.message))
        #expect(event.sourceDirectory.path == "/sourceDirectory/1")
        // A trailing slash follows a symbolic link, so it has to stay.
        #expect(event.relativeTarget == "link//./name/")
    }

    @Test
    func readdir() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_READDIR)
        message.configure {
            $0.event.readdir.target = message.file(path: "/target/1")
        }
        let event = try #require(ReaddirEvent(message.message))
        #expect(event.target.path == "/target/1")
    }

    @Test
    func readlink() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_READLINK)
        message.configure {
            $0.event.readlink.source = message.file(path: "/source/1")
        }
        let event = try #require(ReadlinkEvent(message.message))
        #expect(event.source.path == "/source/1")
    }

    @Test
    func stat() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_STAT)
        message.configure {
            $0.event.stat.target = message.file(path: "/target/1")
        }
        let event = try #require(StatEvent(message.message))
        #expect(event.target.path == "/target/1")
    }

    @Test
    func access() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_ACCESS)
        message.configure {
            $0.event.access.mode = 7
            $0.event.access.target = message.file(path: "/target/2")
        }
        let event = try #require(AccessEvent(message.message))
        #expect(event.mode == 7)
        #expect(event.target.path == "/target/2")
    }

    @Test
    func chdir() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_CHDIR)
        message.configure {
            $0.event.chdir.target = message.file(path: "/target/1")
        }
        let event = try #require(ChdirEvent(message.message))
        #expect(event.target.path == "/target/1")
    }

    @Test
    func chroot() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_CHROOT)
        message.configure {
            $0.event.chroot.target = message.file(path: "/target/1")
        }
        let event = try #require(ChrootEvent(message.message))
        #expect(event.target.path == "/target/1")
    }

    @Test
    func dup() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_DUP)
        message.configure {
            $0.event.dup.target = message.file(path: "/target/1")
        }
        let event = try #require(DupEvent(message.message))
        #expect(event.target.path == "/target/1")
    }

    @Test
    func fcntl() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_FCNTL)
        message.configure {
            $0.event.fcntl.target = message.file(path: "/target/1")
            $0.event.fcntl.cmd = 14
        }
        let event = try #require(FcntlEvent(message.message))
        #expect(event.target.path == "/target/1")
        #expect(event.command == 14)
    }

    @Test
    func mmap() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_MMAP)
        message.configure {
            $0.event.mmap.protection = 7
            $0.event.mmap.max_protection = 14
            $0.event.mmap.flags = 21
            $0.event.mmap.file_pos = 28
            $0.event.mmap.source = message.file(path: "/source/5")
        }
        let event = try #require(MmapEvent(message.message))
        #expect(event.protection == 7)
        #expect(event.maximumProtection == 14)
        #expect(event.flags == 21)
        #expect(event.filePosition == 28)
        #expect(event.source.path == "/source/5")
    }

    @Test
    func mprotect() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_MPROTECT)
        message.configure {
            $0.event.mprotect.protection = 7
            $0.event.mprotect.address = 14
            $0.event.mprotect.size = 21
        }
        let event = try #require(MprotectEvent(message.message))
        #expect(event.protection == 7)
        #expect(event.address == 14)
        #expect(event.byteCount == 21)
    }

    @Test
    func fsgetpath() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_FSGETPATH)
        message.configure {
            $0.event.fsgetpath.target = message.file(path: "/target/1")
        }
        let event = try #require(FsgetpathEvent(message.message))
        #expect(event.target.path == "/target/1")
    }

    @Test
    func searchfs() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SEARCHFS)
        message.configure {
            $0.event.searchfs.attrlist.commonattr = 5
            $0.event.searchfs.target = message.file(path: "/target/2")
        }
        let event = try #require(SearchfsEvent(message.message))
        #expect(event.attributes.commonattr == 5)
        #expect(event.target.path == "/target/2")
    }
}
