#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/blkdev.h>
#include <linux/blk-mq.h>
#include <linux/vmalloc.h>
#include <linux/crypto.h>
#include <crypto/hash.h>
#include <crypto/skcipher.h> 
#include <linux/scatterlist.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Krish");
MODULE_DESCRIPTION("Secure RAM Disk with ChaCha20 Encryption");

#define DISK_NAME "secureram"
#define DISK_SIZE_MB 50          
#define NSECTORS (DISK_SIZE_MB * 1024 * 1024 / 512)
#define KERNEL_SECTOR_SIZE 512

// --- Globals ---
static int major_num = 0;
static u8 *ram_storage;          
static u8 *master_key;           
static struct gendisk *secureram_disk = NULL;
static struct blk_mq_tag_set tag_set;
static struct crypto_skcipher *tfm_cipher = NULL; 
static struct queue_limits lim = {0};

// --- Crypto Helpers ---

static int generate_garbage_key(void) {
    struct crypto_shash *alg;
    struct shash_desc *desc;
    u8 *garbage_data;
    int ret = 0;

    garbage_data = kmalloc(1024, GFP_KERNEL); 
    master_key = kmalloc(32, GFP_KERNEL);     

    if (!garbage_data || !master_key) return -ENOMEM;

    alg = crypto_alloc_shash("sha256", 0, 0);
    if (IS_ERR(alg)) {
        kfree(garbage_data);
        return PTR_ERR(alg);
    }

    desc = kmalloc(sizeof(struct shash_desc) + crypto_shash_descsize(alg), GFP_KERNEL);
    if (!desc) {
        crypto_free_shash(alg);
        kfree(garbage_data);
        return -ENOMEM;
    }
    desc->tfm = alg;

    ret = crypto_shash_digest(desc, garbage_data, 1024, master_key);
    
    print_hex_dump(KERN_INFO, "SecureRAM Key: ", DUMP_PREFIX_NONE, 16, 1, master_key, 32, false);

    kfree(desc);
    crypto_free_shash(alg);
    kfree(garbage_data);
    return ret;
}

// The Safe Transfer Function (Uses Bounce Buffer)
// The Fixed Transfer Function (Sector-Granular Encryption)
static int crypto_transfer(struct bio_vec *bvec, sector_t start_sector, int write) {
    struct skcipher_request *req;
    struct scatterlist sg;
    u8 *iv;
    u8 *bounce_buf;
    u8 *page_virt;
    int ret = 0;
    unsigned int offset_in_bvec = 0;
    sector_t current_sector = start_sector;

    // 1. Allocate Allocations (Atomic)
    req = skcipher_request_alloc(tfm_cipher, GFP_ATOMIC);
    if (!req) return -ENOMEM;

    iv = kzalloc(16, GFP_ATOMIC);
    if (!iv) {
        skcipher_request_free(req);
        return -ENOMEM;
    }
    
    // Allocate a small 512-byte bounce buffer for single-sector processing
    bounce_buf = kmalloc(KERNEL_SECTOR_SIZE, GFP_ATOMIC);
    if (!bounce_buf) {
        kfree(iv);
        skcipher_request_free(req);
        return -ENOMEM;
    }

    // Map the OS memory page so we can read/write it
    page_virt = kmap_atomic(bvec->bv_page);
    u8 *buffer_ptr = page_virt + bvec->bv_offset;

    // 2. Loop through the data 512 bytes at a time
    while (offset_in_bvec < bvec->bv_len) {
        // Set IV for THIS specific sector
        memset(iv, 0, 16);
        memcpy(iv, &current_sector, sizeof(sector_t));

        u8 *disk_loc = ram_storage + (current_sector * KERNEL_SECTOR_SIZE);
        u8 *user_data_loc = buffer_ptr + offset_in_bvec;

        if (write) {
            // WRITE: User -> Bounce -> Encrypt -> RAM
            memcpy(bounce_buf, user_data_loc, KERNEL_SECTOR_SIZE); // Copy 512 bytes
            
            sg_init_one(&sg, bounce_buf, KERNEL_SECTOR_SIZE);
            skcipher_request_set_crypt(req, &sg, &sg, KERNEL_SECTOR_SIZE, iv);
            
            ret = crypto_skcipher_encrypt(req);
            if (ret) break;
            
            memcpy(disk_loc, bounce_buf, KERNEL_SECTOR_SIZE); // Store ciphertext
        } else {
            // READ: RAM -> Bounce -> Decrypt -> User
            memcpy(bounce_buf, disk_loc, KERNEL_SECTOR_SIZE); // Fetch ciphertext
            
            sg_init_one(&sg, bounce_buf, KERNEL_SECTOR_SIZE);
            skcipher_request_set_crypt(req, &sg, &sg, KERNEL_SECTOR_SIZE, iv);
            
            ret = crypto_skcipher_decrypt(req);
            if (ret) break;
            
            memcpy(user_data_loc, bounce_buf, KERNEL_SECTOR_SIZE); // Give plaintext
        }

        // Move to next sector
        offset_in_bvec += KERNEL_SECTOR_SIZE;
        current_sector++;
    }

    // 3. Cleanup
    kunmap_atomic(page_virt);
    kfree(bounce_buf);
    kfree(iv);
    skcipher_request_free(req);
    
    return ret;
}

// --- Block Device Operations ---

static blk_status_t secureram_queue_rq(struct blk_mq_hw_ctx *hctx, const struct blk_mq_queue_data *bd) {
    struct request *rq = bd->rq;
    struct bio_vec bvec;
    struct req_iterator iter;
    sector_t pos_sector = blk_rq_pos(rq);
    int write = rq_data_dir(rq) == WRITE;
    int err = 0;

    blk_mq_start_request(rq);

    rq_for_each_segment(bvec, rq, iter) {
        err = crypto_transfer(&bvec, pos_sector, write);
        if (err) break;
        pos_sector += bvec.bv_len / KERNEL_SECTOR_SIZE;
    }

    if (err)
        blk_mq_end_request(rq, BLK_STS_IOERR);
    else
        blk_mq_end_request(rq, BLK_STS_OK);

    return BLK_STS_OK;
}

static struct blk_mq_ops secureram_mq_ops = {
    .queue_rq = secureram_queue_rq,
};

static const struct block_device_operations secureram_fops = {
    .owner = THIS_MODULE,
};

static int __init secureram_init(void) {
    printk(KERN_INFO "SecureRAM: Initializing...\n");

    if (generate_garbage_key() < 0) return -ENOMEM;

    tfm_cipher = crypto_alloc_skcipher("chacha20", 0, 0);
    if (IS_ERR(tfm_cipher)) {
        kfree(master_key);
        return PTR_ERR(tfm_cipher);
    }
    
    if (crypto_skcipher_setkey(tfm_cipher, master_key, 32)) {
        crypto_free_skcipher(tfm_cipher);
        kfree(master_key);
        return -EAGAIN;
    }

    ram_storage = vmalloc(DISK_SIZE_MB * 1024 * 1024);
    if (!ram_storage) {
        crypto_free_skcipher(tfm_cipher);
        kfree(master_key);
        return -ENOMEM;
    }

    major_num = register_blkdev(0, DISK_NAME);
    if (major_num < 0) return major_num;

    memset(&tag_set, 0, sizeof(tag_set));
    tag_set.ops = &secureram_mq_ops;
    tag_set.nr_hw_queues = 1;
    tag_set.queue_depth = 128;
    tag_set.numa_node = NUMA_NO_NODE;
    tag_set.flags = BLK_MQ_F_SHOULD_MERGE;
    
    if (blk_mq_alloc_tag_set(&tag_set)) return -ENOMEM;

    secureram_disk = blk_mq_alloc_disk(&tag_set, NULL, NULL);
    if (IS_ERR(secureram_disk)) {
        blk_mq_free_tag_set(&tag_set);
        unregister_blkdev(major_num, DISK_NAME);
        vfree(ram_storage);
        return PTR_ERR(secureram_disk);
    }

    secureram_disk->major = major_num;
    secureram_disk->first_minor = 0;
    secureram_disk->minors = 1;
    secureram_disk->fops = &secureram_fops;
    strcpy(secureram_disk->disk_name, DISK_NAME "0");
    set_capacity(secureram_disk, NSECTORS);

    if (add_disk(secureram_disk)) {
         put_disk(secureram_disk); 
         blk_mq_free_tag_set(&tag_set);
         unregister_blkdev(major_num, DISK_NAME);
         vfree(ram_storage);
         return -ENOMEM;
    }

    printk(KERN_INFO "SecureRAM: Device /dev/secureram0 Live with Bounce Buffers!\n");
    return 0;
}

static void __exit secureram_exit(void) {
    del_gendisk(secureram_disk);
    put_disk(secureram_disk);
    blk_mq_free_tag_set(&tag_set);
    unregister_blkdev(major_num, DISK_NAME);
    vfree(ram_storage);
    if (tfm_cipher) crypto_free_skcipher(tfm_cipher);
    kfree(master_key);
    printk(KERN_INFO "SecureRAM: Unloaded.\n");
}

module_init(secureram_init);
module_exit(secureram_exit);